use crate::*;
use std::collections::{BTreeMap, BTreeSet};

/// Canonical projections are encoded by the trusted codec over supplied bytes.
/// Keeping this seam in core avoids a serialization or hashing dependency here.
pub enum FixedProjection<'a> {
    SourceClosure(&'a SourceSnapshot),
    Source(&'a SourceSnapshot),
    Compilation(&'a CompilationSnapshot),
    Lock(&'a LockSnapshot),
    Recipe(&'a RecipeIr),
    Operation(&'a Operation),
    Candidate(&'a CandidateManifest),
    Metadata(&'a MetadataCandidateInput),
    Plan(&'a BoundPlanCore),
}

/// Only an explicitly composed, process-local offline backend supplies this
/// service. It may read its fixed in-memory closure, never resolve remote refs,
/// load another lock, initialize a driver or select another validator.
pub trait FixedDataValidator: ValueSchemaValidator {
    fn project(&self, value: FixedProjection<'_>) -> Result<(ArtifactRef, Bytes), DomainViolation>;
    fn digest_bytes(&self, domain: &Name, bytes: &[u8]) -> Result<Digest, DomainViolation>;
    fn attest(
        &self,
        schema: &SchemaRef,
        subject: &ArtifactRef,
    ) -> Result<ValidationProof, DomainViolation>;
    fn check_schema_closure(&self, closure: &SchemaClosure) -> Result<(), DomainViolation>;
    fn check_recipe_types(
        &self,
        recipe: &RecipeIr,
        lock: &LockSnapshot,
    ) -> Result<(), DomainViolation>;
}

pub struct ValidationPolicy {
    pub validator: PinnedComponent,
    pub lock_schema: SchemaRef,
    pub recipe_schema: SchemaRef,
    pub candidate_schema: SchemaRef,
    pub source_budget: ResourceBudget,
}

pub struct StandardDomainSemantics<B> {
    backend: B,
    policy: ValidationPolicy,
}

fn fail(code: DomainViolationCode, message: &str) -> DomainViolation {
    DomainViolation {
        code,
        diagnostics: vec![Diagnostic {
            code: StandardScalars
                .name(
                    match code {
                        DomainViolationCode::DigestMismatch => "migra.storage.integrity_mismatch",
                        DomainViolationCode::BudgetExceeded => "migra.input.budget_exceeded",
                        DomainViolationCode::TypeMismatch => "migra.authoring.type_mismatch",
                        _ => "migra.input.invalid_value",
                    }
                    .into(),
                )
                .unwrap(),
            severity: Severity::Error,
            message: message.into(),
            path: Location::None,
            related: vec![],
            redacted_details: BTreeMap::new(),
        }],
    }
}

fn unique<T: Ord>(values: impl IntoIterator<Item = T>) -> Result<(), DomainViolation> {
    let mut seen = BTreeSet::new();
    for value in values {
        if !seen.insert(value) {
            return Err(fail(
                DomainViolationCode::DuplicateIdentity,
                "Fixed declarations contain a duplicate identity.",
            ));
        }
    }
    Ok(())
}

fn exact_version(component: &PinnedComponent) -> Result<(), DomainViolation> {
    if component.version.is_empty()
        || component.version == "latest"
        || component
            .version
            .chars()
            .any(|ch| ch.is_whitespace() || "~^*<>=|".contains(ch))
    {
        return Err(fail(
            DomainViolationCode::UnsupportedSemantics,
            "A locked component requires an exact version.",
        ));
    }
    unique(component.assets.iter().map(|a| &a.name))
}

impl<B: FixedDataValidator> StandardDomainSemantics<B> {
    pub fn new(backend: B, policy: ValidationPolicy) -> Result<Self, DomainViolation> {
        exact_version(&policy.validator)?;
        Ok(Self { backend, policy })
    }

    fn bytes(&self, reference: &BlobRef, bytes: &[u8]) -> Result<(), DomainViolation> {
        if reference.byte_length != bytes.len() as u64
            || self
                .backend
                .digest_bytes(reference.digest.domain(), bytes)?
                != reference.digest
        {
            return Err(fail(
                DomainViolationCode::DigestMismatch,
                "Fixed bytes differ from their digest or declared length.",
            ));
        }
        Ok(())
    }

    fn projection(&self, projection: FixedProjection<'_>) -> Result<ArtifactRef, DomainViolation> {
        let (reference, bytes) = self.backend.project(projection)?;
        self.bytes(
            &BlobRef {
                digest: reference.digest.clone(),
                byte_length: reference.byte_length,
            },
            &bytes,
        )?;
        Ok(reference)
    }

    fn proof(
        &self,
        schema: &SchemaRef,
        subject: &ArtifactRef,
        proofs: &[ValidationProof],
    ) -> Result<(), DomainViolation> {
        if !proofs.iter().any(|proof| {
            let claims = proof.claims();
            claims.schema == schema
                && claims.subject == subject
                && claims.validator == &self.policy.validator
        }) {
            return Err(fail(
                DomainViolationCode::MissingFixedBytes,
                "The exact schema, subject and trusted validator attestation is missing.",
            ));
        }
        Ok(())
    }

    fn attest(
        &self,
        schema: &SchemaRef,
        subject: &ArtifactRef,
    ) -> Result<Vec<ValidationProof>, DomainViolation> {
        let proofs = vec![self.backend.attest(schema, subject)?];
        self.proof(schema, subject, &proofs)?;
        Ok(proofs)
    }

    fn operation(&self, operation: &Operation, lock: &LockSnapshot) -> Result<(), DomainViolation> {
        let Some(registration) = lock
            .operations
            .iter()
            .find(|r| r.r#type == operation.r#type && r.version == operation.version)
        else {
            return Err(fail(
                DomainViolationCode::UnsupportedSemantics,
                "The operation type and version are not registered in this lock.",
            ));
        };
        if registration.schema != operation.schema
            || registration.payload_schema != operation.payload.schema
            || !registration
                .required_capabilities
                .is_subset(&operation.required_capabilities)
            || !lock
                .profiles
                .iter()
                .any(|p| registration.profiles.contains(&p.profile_id))
        {
            return Err(fail(
                DomainViolationCode::UnsupportedSemantics,
                "The operation schema, capabilities or runtime profile differ from the lock.",
            ));
        }
        Ok(())
    }

    fn fixed_value(&self, input: &CompileInput) -> Result<(), DomainViolation> {
        let value = match &input.value {
            ValueExpr::Literal { value } => ResolvedValue::Public {
                r#type: input.r#type.clone(),
                value: value.clone(),
            },
            ValueExpr::Null => ResolvedValue::Null {
                r#type: input.r#type.clone(),
            },
            _ => {
                return Err(fail(
                    DomainViolationCode::PhaseMismatch,
                    "A fixed input requires a literal value.",
                ));
            }
        };
        self.backend.validate_value(&input.r#type, &value)
    }
}

impl<B: FixedDataValidator> DomainSemantics for StandardDomainSemantics<B> {
    fn validate_source(
        &self,
        source: SourceSnapshot,
        budget: ResourceBudget,
    ) -> Result<Validated<SourceSnapshot>, DomainViolation> {
        unique(source.files.iter().map(|f| &f.path))?;
        if !source
            .files
            .iter()
            .any(|f| f.path == source.entry && f.role == SourceRole::Document)
        {
            return Err(fail(
                DomainViolationCode::UnresolvedReference,
                "The source entry must be a document in the fixed closure.",
            ));
        }
        let mut total = 0_u64;
        for file in &source.files {
            total = total.checked_add(file.bytes.len() as u64).ok_or_else(|| {
                fail(
                    DomainViolationCode::BudgetExceeded,
                    "Source byte count overflowed.",
                )
            })?;
        }
        for (name, limit) in &budget.limits {
            let measured = match name.as_str() {
                "source.files" => source.files.len() as u64,
                "source.bytes" => total,
                "source.file_bytes" => source
                    .files
                    .iter()
                    .map(|f| f.bytes.len() as u64)
                    .max()
                    .unwrap_or(0),
                _ => {
                    return Err(fail(
                        DomainViolationCode::UnsupportedSemantics,
                        "The source budget contains an unsupported limit.",
                    ));
                }
            };
            if measured > *limit {
                return Err(fail(
                    DomainViolationCode::BudgetExceeded,
                    "The fixed source closure exceeds its budget.",
                ));
            }
        }
        for file in &source.files {
            self.bytes(
                &BlobRef {
                    digest: file.digest.clone(),
                    byte_length: file.bytes.len() as u64,
                },
                &file.bytes,
            )?;
        }
        if self
            .projection(FixedProjection::SourceClosure(&source))?
            .digest
            != source.source_digest
        {
            return Err(fail(
                DomainViolationCode::DigestMismatch,
                "The source closure digest does not match the fixed files.",
            ));
        }
        Ok(Validated::checked(source))
    }

    fn validate_lock_projection(
        &self,
        lock: LockSnapshot,
        proofs: Vec<ValidationProof>,
    ) -> Result<Validated<LockSnapshot>, DomainViolation> {
        let (reference, projection) = self.backend.project(FixedProjection::Lock(&lock))?;
        if reference != lock.artifact || projection != lock.bytes {
            return Err(fail(
                DomainViolationCode::DigestMismatch,
                "The lock projection and fixed bytes disagree.",
            ));
        }
        self.bytes(
            &BlobRef {
                digest: lock.artifact.digest.clone(),
                byte_length: lock.artifact.byte_length,
            },
            &lock.bytes,
        )?;
        self.proof(&self.policy.lock_schema, &lock.artifact, &proofs)?;
        exact_version(&lock.compiler)?;
        exact_version(&lock.project_config.normalizer)?;
        unique(
            lock.document_profiles
                .iter()
                .map(|p| (p.kind as u8, p.dsl_version.clone())),
        )?;
        for profile in &lock.document_profiles {
            exact_version(&profile.normalizer)?;
        }
        unique(lock.writers.iter().map(|w| &w.id))?;
        for writer in &lock.writers {
            exact_version(&writer.component)?;
        }
        unique(lock.profiles.iter())?;
        unique(lock.schemas.documents.iter().map(|s| &s.name))?;
        unique(lock.schemas.roots.iter().map(|s| (&s.id, &s.revision)))?;
        unique(lock.operations.iter().map(|op| (&op.r#type, &op.version)))?;
        let profiles: BTreeSet<_> = lock.profiles.iter().map(|p| &p.profile_id).collect();
        for operation in &lock.operations {
            if operation.profiles.is_empty()
                || operation.profiles.iter().any(|p| !profiles.contains(p))
            {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "An operation profile is absent from the fixed runtime closure.",
                ));
            }
        }
        self.backend.check_schema_closure(&lock.schemas)?;
        Ok(Validated::checked(lock))
    }

    fn validate_recipe(
        &self,
        recipe: RecipeIr,
        lock: &Validated<LockSnapshot>,
        proofs: Vec<ValidationProof>,
    ) -> Result<Validated<RecipeIr>, DomainViolation> {
        let lock = lock.get();
        let subject = self.projection(FixedProjection::Recipe(&recipe))?;
        self.proof(&self.policy.recipe_schema, &subject, &proofs)?;
        let project = match &recipe.context {
            CandidateContext::Graph { project_id, .. }
            | CandidateContext::Metadata { project_id, .. } => project_id,
        };
        if *project != lock.project_id {
            return Err(fail(
                DomainViolationCode::IdentityMismatch,
                "The recipe belongs to another locked project.",
            ));
        }
        let qualified = check_recipe_structure(&recipe)?;
        for step in &qualified {
            match &step.step {
                Step::Invoke(v) => self.operation(&v.operation, lock)?,
                Step::Assert(v) => self.operation(&v.probe, lock)?,
                _ => {}
            }
        }
        self.backend.check_recipe_types(&recipe, lock)?;
        Ok(Validated::checked(recipe))
    }

    fn validate_candidate(
        &self,
        bundle: CandidateBundle,
        input: CandidateValidationInput,
    ) -> Result<Validated<CandidateBundle>, DomainViolation> {
        let (
            lock,
            expected_source,
            source_digest,
            context,
            compiler,
            writer_snapshot,
            base_candidate,
        ) = match input {
            CandidateValidationInput::SourceCompilation { snapshot } => {
                self.validate_source(snapshot.source.clone(), self.policy.source_budget.clone())?;
                if self
                    .projection(FixedProjection::Compilation(&snapshot))?
                    .digest
                    != snapshot.snapshot_digest
                {
                    return Err(fail(
                        DomainViolationCode::DigestMismatch,
                        "The compilation snapshot digest does not match its fixed inputs.",
                    ));
                }
                if snapshot.project_id != snapshot.lock.project_id {
                    return Err(fail(
                        DomainViolationCode::IdentityMismatch,
                        "The compilation project differs from its lock.",
                    ));
                }
                unique(snapshot.build_inputs.iter().map(|i| &i.name))?;
                for supplied in &snapshot.build_inputs {
                    let declaration = bundle
                        .ir
                        .inputs
                        .iter()
                        .find(|i| i.name == supplied.name)
                        .ok_or_else(|| {
                            fail(
                                DomainViolationCode::UnresolvedReference,
                                "An undeclared build input was supplied.",
                            )
                        })?;
                    if declaration.phase != InputPhase::Build
                        || declaration.r#type != supplied.r#type
                        || !matches!(supplied.value, ValueExpr::Literal { .. } | ValueExpr::Null)
                        || declaration.default.as_ref() != Some(&supplied.value)
                    {
                        return Err(fail(
                            DomainViolationCode::PhaseMismatch,
                            "Build inputs must be fixed in their declared recipe slots.",
                        ));
                    }
                    self.fixed_value(supplied)?;
                }
                if bundle.ir.inputs.iter().any(|i| {
                    i.phase == InputPhase::Build
                        && i.required
                        && i.default.is_none()
                        && !snapshot
                            .build_inputs
                            .iter()
                            .any(|supplied| supplied.name == i.name)
                }) {
                    return Err(fail(
                        DomainViolationCode::UnresolvedReference,
                        "A required build input is missing.",
                    ));
                }
                let source = self.projection(FixedProjection::Source(&snapshot.source))?;
                (
                    snapshot.lock.clone(),
                    source,
                    snapshot.source.source_digest,
                    CandidateContext::Graph {
                        project_id: snapshot.project_id,
                        graph_id: snapshot.graph_id,
                    },
                    snapshot.lock.compiler.clone(),
                    Some(snapshot.snapshot_digest),
                    snapshot.base_candidate,
                )
            }
            CandidateValidationInput::MetadataBuild { input, lock } => {
                if input.project_id != lock.project_id {
                    return Err(fail(
                        DomainViolationCode::IdentityMismatch,
                        "The metadata builder belongs to another project.",
                    ));
                }
                exact_version(&input.builtin_recipe)?;
                let source = self.projection(FixedProjection::Metadata(&input))?;
                let context = CandidateContext::Metadata {
                    project_id: input.project_id,
                    selection: Box::new(input.selection),
                    intent: Box::new(input.intent),
                };
                let source_digest = source.digest.clone();
                let compiler = lock.compiler.clone();
                (*lock, source, source_digest, context, compiler, None, None)
            }
        };
        let lock_proofs = self.attest(&self.policy.lock_schema, &lock.artifact)?;
        let lock = self.validate_lock_projection(lock, lock_proofs)?;
        let ir_ref = self.projection(FixedProjection::Recipe(&bundle.ir))?;
        let ir_proofs = self.attest(&self.policy.recipe_schema, &ir_ref)?;
        self.validate_recipe(bundle.ir.clone(), &lock, ir_proofs)?;
        if bundle.manifest.candidate_version.get() != 1
            || bundle.manifest.context != context
            || bundle.ir.context != context
            || bundle.manifest.ir != ir_ref
            || bundle.manifest.source != expected_source
            || bundle.manifest.source_digest != source_digest
            || bundle.manifest.lock != lock.get().artifact
            || bundle.manifest.compiler != compiler
            || bundle.manifest.base_candidate != base_candidate
            || bundle
                .manifest
                .base_candidate
                .as_ref()
                .is_some_and(|base| base.kind.as_str() != "migra.candidate")
        {
            return Err(fail(
                DomainViolationCode::IdentityMismatch,
                "The candidate differs from its original compilation or metadata closure.",
            ));
        }
        if let Some(writer) = &bundle.manifest.writer_attempt {
            if writer_snapshot.as_ref() != Some(&writer.snapshot)
                || writer.evidence.is_empty()
                || !lock.get().writers.contains(&writer.writer)
            {
                return Err(fail(
                    DomainViolationCode::IdentityMismatch,
                    "The writer output is not bound to the original locked attempt.",
                ));
            }
        }
        unique(bundle.manifest.assets.iter().map(|a| &a.path))?;
        unique(bundle.manifest.schemas.iter().map(|s| (&s.id, &s.revision)))?;
        if bundle
            .manifest
            .schemas
            .iter()
            .any(|schema| !lock.get().schemas.roots.contains(schema))
        {
            return Err(fail(
                DomainViolationCode::UnresolvedReference,
                "A candidate schema is outside the fixed lock closure.",
            ));
        }
        unique(bundle.blobs.iter().map(|b| &b.reference.digest))?;
        for blob in &bundle.blobs {
            self.bytes(&blob.reference, &blob.bytes)?;
        }
        for asset in &bundle.manifest.assets {
            if !bundle.blobs.iter().any(|b| b.reference == asset.blob) {
                return Err(fail(
                    DomainViolationCode::MissingFixedBytes,
                    "A candidate asset is absent from its fixed byte closure.",
                ));
            }
        }
        let candidate = self.projection(FixedProjection::Candidate(&bundle.manifest))?;
        if candidate != bundle.candidate {
            return Err(fail(
                DomainViolationCode::DigestMismatch,
                "The candidate reference differs from its canonical manifest.",
            ));
        }
        self.attest(&self.policy.candidate_schema, &candidate)?;
        Ok(Validated::checked(bundle))
    }

    fn validate_plan_core(
        &self,
        plan: BoundPlanCore,
        candidate: &Validated<CandidateBundle>,
    ) -> Result<Validated<BoundPlanCore>, DomainViolation> {
        let candidate = candidate.get();
        if plan.candidate != candidate.candidate {
            return Err(fail(
                DomainViolationCode::IdentityMismatch,
                "The plan references another candidate.",
            ));
        }
        if let CandidateContext::Metadata { intent, .. } = &candidate.ir.context {
            if **intent != plan.intent {
                return Err(fail(
                    DomainViolationCode::IdentityMismatch,
                    "The metadata plan intent differs from its fixed candidate.",
                ));
            }
        }
        unique(plan.bindings.iter().map(|b| &b.resource))?;
        unique(plan.plan_inputs.iter().map(|i| &i.name))?;
        unique(plan.semantic_secrets.iter().map(|i| &i.name))?;
        unique(plan.conditions.iter().map(|i| &i.id))?;
        if plan.obligations != candidate.ir.obligations {
            return Err(fail(
                DomainViolationCode::IdentityMismatch,
                "Planning cannot silently replace candidate obligations.",
            ));
        }
        if candidate
            .ir
            .resources
            .iter()
            .any(|r| !plan.bindings.iter().any(|b| b.resource == r.name))
        {
            return Err(fail(
                DomainViolationCode::UnresolvedReference,
                "Every declared resource requires a fixed plan binding.",
            ));
        }
        if matches!(
            plan.intent,
            PlanIntent::Scope { .. } | PlanIntent::Prune { .. }
        ) && plan.bindings.is_empty()
        {
            return Err(fail(
                DomainViolationCode::ScopeViolation,
                "A scope or storage intent requires its actual authority binding.",
            ));
        }
        match (&plan.intent, &plan.recovery_link) {
            (
                PlanIntent::Recover { from_run } | PlanIntent::Repair { from_run, .. },
                Some(link),
            ) if *from_run == link.run_id => {}
            (PlanIntent::Recover { .. } | PlanIntent::Repair { .. }, _) => {
                return Err(fail(
                    DomainViolationCode::IdentityMismatch,
                    "Recovery must bind the original run and its expected revision.",
                ));
            }
            _ => {}
        }
        for supplied in &plan.plan_inputs {
            let Some(input) = candidate.ir.inputs.iter().find(|i| i.name == supplied.name) else {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "The plan supplies an undeclared input.",
                ));
            };
            if input.phase != InputPhase::Plan
                || input.r#type != supplied.r#type
                || !matches!(supplied.value, ValueExpr::Literal { .. } | ValueExpr::Null)
            {
                return Err(fail(
                    DomainViolationCode::PhaseMismatch,
                    "Plan values can fill only declared plan slots.",
                ));
            }
            self.fixed_value(supplied)?;
        }
        if candidate.ir.inputs.iter().any(|i| {
            i.phase == InputPhase::Plan
                && i.required
                && i.default.is_none()
                && !plan
                    .plan_inputs
                    .iter()
                    .any(|supplied| supplied.name == i.name)
        }) {
            return Err(fail(
                DomainViolationCode::UnresolvedReference,
                "A required plan input is missing.",
            ));
        }
        for secret in &plan.semantic_secrets {
            let Some(declaration) = candidate.ir.secrets.iter().find(|s| s.name == secret.name)
            else {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "A semantic secret is undeclared.",
                ));
            };
            if declaration.purpose != SecretPurpose::SemanticPayload
                || declaration.r#type != secret.r#type
                || secret.version.is_empty()
            {
                return Err(fail(
                    DomainViolationCode::TypeMismatch,
                    "The semantic secret purpose, type or fixed version is invalid.",
                ));
            }
        }
        for binding in &plan.bindings {
            if matches!(plan.intent, PlanIntent::Scope { .. })
                && !matches!(binding.identity, BindingIdentity::DatabaseScope { .. })
            {
                return Err(fail(
                    DomainViolationCode::ScopeViolation,
                    "A scope transition requires a database-scope binding.",
                ));
            }
            if matches!(plan.intent, PlanIntent::Prune { .. })
                && !matches!(binding.identity, BindingIdentity::Storage { .. })
            {
                return Err(fail(
                    DomainViolationCode::ScopeViolation,
                    "Pruning requires a storage binding.",
                ));
            }
            if !candidate
                .ir
                .resources
                .iter()
                .any(|r| r.name == binding.resource)
            {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "The plan binds an undeclared resource.",
                ));
            }
            if let BindingIdentity::DatabaseGraph { history, .. } = &binding.identity {
                match &candidate.ir.context {
                    CandidateContext::Graph {
                        project_id,
                        graph_id,
                    } if *project_id == history.project_id && *graph_id == history.graph_id => {}
                    CandidateContext::Metadata { project_id, .. }
                        if *project_id == history.project_id => {}
                    _ => {
                        return Err(fail(
                            DomainViolationCode::IdentityMismatch,
                            "The real history identity differs from the candidate graph.",
                        ));
                    }
                }
            }
        }
        if self.projection(FixedProjection::Plan(&plan))? != plan.plan {
            return Err(fail(
                DomainViolationCode::DigestMismatch,
                "The plan reference differs from its canonical fixed meaning.",
            ));
        }
        Ok(Validated::checked(plan))
    }

    fn qualify_steps(
        &self,
        recipe: &Validated<RecipeIr>,
    ) -> Result<Vec<QualifiedStep>, DomainViolation> {
        check_recipe_structure(recipe.get())
    }

    fn resolve_value(
        &self,
        expression: ValueExpr,
        expected_type: TypeRef,
        environment: ValueEnvironment,
    ) -> Result<ResolvedValue, DomainViolation> {
        resolve_typed_value(expression, expected_type, environment, &self.backend)
    }

    fn ready_steps(
        &self,
        recipe: &Validated<RecipeIr>,
        run: &Validated<RunState>,
    ) -> Result<Vec<Readiness>, DomainViolation> {
        top_level_readiness(recipe, run)
    }
}

#[cfg(test)]
mod tests;
