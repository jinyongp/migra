//! Candidate assembly is deterministic over fixed bytes and a validated recipe.
//! It produces an immutable bundle; publication remains an application operation.
use crate::{AssemblyInput, CandidateAssembler, backend::FixedBackend};
use migra_app::foundation::PortError;
use migra_contracts::{
    self as w,
    semantic_json::{self, SemanticBridgeError},
};
use migra_core::{
    self as c, DomainSemantics, FixedDataValidator, ScalarSemantics, StandardScalars,
};
use std::collections::{BTreeMap, BTreeSet};

pub struct BuiltinAssembler<'a, D, E> {
    backend: &'a FixedBackend<D>,
    policy: &'a c::ValidationPolicy,
    errors: E,
}
fn failure(code: c::DomainViolationCode, message: &str) -> c::DomainViolation {
    c::DomainViolation {
        code,
        diagnostics: vec![c::Diagnostic {
            code: StandardScalars
                .name("migra.input.invalid_value".into())
                .unwrap(),
            severity: c::Severity::Error,
            message: message.into(),
            path: c::Location::None,
            related: vec![],
            redacted_details: BTreeMap::new(),
        }],
    }
}
fn cap(input: &AssemblyInput, name: &str) -> u64 {
    input
        .budget
        .limits
        .iter()
        .find(|(key, _)| key.as_str() == name)
        .map(|(_, value)| *value)
        .unwrap_or(0)
}
impl<'a, D, E> BuiltinAssembler<'a, D, E> {
    pub fn new(backend: &'a FixedBackend<D>, policy: &'a c::ValidationPolicy, errors: E) -> Self {
        Self {
            backend,
            policy,
            errors,
        }
    }
}
impl<D: Fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError>, E>
    BuiltinAssembler<'_, D, E>
{
    fn assemble_checked(
        &self,
        input: AssemblyInput,
    ) -> Result<c::CandidateBundle, c::DomainViolation> {
        let max_objects = cap(&input, "compiler.objects").min(4096);
        let max_bytes = cap(&input, "compiler.bytes").min(67_108_864);
        if input.lowerings.len() as u64 > max_objects {
            return Err(failure(
                c::DomainViolationCode::BudgetExceeded,
                "The lowering count exceeds the assembly budget.",
            ));
        }
        let recipe = input.recipe.get().clone();
        let (ir, ir_bytes) = self.backend.project(c::FixedProjection::Recipe(&recipe))?;
        let ir_json: serde_json::Value = serde_json::from_slice(&ir_bytes).map_err(|_| {
            failure(
                c::DomainViolationCode::InvalidShape,
                "The recipe projection is not JSON.",
            )
        })?;
        let (source, _) = self
            .backend
            .project(c::FixedProjection::Source(&input.snapshot.source))?;
        let mut assets = BTreeMap::<String, c::AssetEntry>::new();
        let mut blobs = BTreeMap::<c::Digest, c::BlobBytes>::new();
        let mut entries = vec![];
        let mut retained = BTreeSet::from([
            input.snapshot.lock.artifact.clone(),
            source.clone(),
            ir.clone(),
        ]);
        let mut observations = BTreeSet::new();
        let mut boundaries = BTreeSet::new();
        for lowering in input.lowerings {
            if lowering.recipe.context != recipe.context {
                return Err(failure(
                    c::DomainViolationCode::IdentityMismatch,
                    "A lowering belongs to another candidate context.",
                ));
            }
            for blob in lowering.generated_blobs {
                if blob.bytes.len() as u64 > max_bytes
                    || (blobs.len() as u64 >= max_objects
                        && !blobs.contains_key(&blob.reference.digest))
                {
                    return Err(failure(
                        c::DomainViolationCode::BudgetExceeded,
                        "Generated blob limits are checked before hashing or retaining bytes.",
                    ));
                }
                if blob.reference.digest.domain().as_str() != "migra/blob/1/raw-sha256"
                    || blob.reference.byte_length != blob.bytes.len() as u64
                    || self
                        .backend
                        .digest_bytes(blob.reference.digest.domain(), &blob.bytes)?
                        != blob.reference.digest
                {
                    return Err(failure(
                        c::DomainViolationCode::DigestMismatch,
                        "A generated blob differs from its declared raw SHA-256 and length.",
                    ));
                }
                if let Some(previous) = blobs.get(&blob.reference.digest) {
                    if previous != &blob {
                        return Err(failure(
                            c::DomainViolationCode::DigestMismatch,
                            "A generated blob reference identifies conflicting bytes.",
                        ));
                    }
                } else {
                    blobs.insert(blob.reference.digest.clone(), blob);
                }
            }
            for asset in lowering.assets {
                if let Some(previous) = assets.get(asset.path.as_str()) {
                    if previous != &asset {
                        return Err(failure(
                            c::DomainViolationCode::DuplicateIdentity,
                            "Two lowerings define different assets at the same virtual path.",
                        ));
                    }
                } else {
                    assets.insert(asset.path.as_str().into(), asset);
                }
            }
            for entry in lowering.source_map {
                if ir_json.pointer(entry.output_pointer.as_str()).is_none() {
                    return Err(failure(
                        c::DomainViolationCode::UnresolvedReference,
                        "A provenance pointer does not identify final recipe data.",
                    ));
                }
                let source = input
                    .snapshot
                    .source
                    .files
                    .iter()
                    .find(|file| file.path == entry.source_path)
                    .ok_or_else(|| {
                        failure(
                            c::DomainViolationCode::UnresolvedReference,
                            "A provenance entry names a file outside the frozen source.",
                        )
                    })?;
                if entry.byte_range.as_ref().is_some_and(|range| {
                    range.start > range.end || range.end > source.bytes.len() as u64
                }) {
                    return Err(failure(
                        c::DomainViolationCode::InvalidShape,
                        "A provenance byte range escapes its original source.",
                    ));
                }
                entries.push(semantic_json::provenance(&entry).map_err(|_| {
                    failure(
                        c::DomainViolationCode::InvalidShape,
                        "A provenance entry cannot be encoded.",
                    )
                })?);
            }
            match lowering.determinism {
                c::Determinism::Deterministic { inputs } => {
                    for reference in inputs {
                        self.backend.read(&reference)?;
                        retained.insert(reference);
                    }
                }
                c::Determinism::BoundedNondeterminism {
                    observations: refs,
                    boundaries: declared,
                } => {
                    let attempt = input.writer_attempt.as_ref().ok_or_else(|| {
                        failure(
                            c::DomainViolationCode::IdentityMismatch,
                            "Bounded writer output requires its original recorded attempt.",
                        )
                    })?;
                    if declared.is_empty()
                        || refs.is_empty()
                        || refs
                            .iter()
                            .any(|reference| !attempt.evidence.contains(reference))
                    {
                        return Err(failure(
                            c::DomainViolationCode::IdentityMismatch,
                            "Bounded observations are not covered by the recorded writer attempt.",
                        ));
                    }
                    for reference in refs {
                        self.backend.read(&reference)?;
                        observations.insert(reference);
                    }
                    boundaries.extend(declared);
                }
            }
            if assets.len() as u64 > max_objects
                || blobs.len() as u64 > max_objects
                || entries.len() as u64 > max_objects
            {
                return Err(failure(
                    c::DomainViolationCode::BudgetExceeded,
                    "Assembly entries exceed their declared budget.",
                ));
            }
        }
        for asset in assets.values() {
            if !blobs.contains_key(&asset.blob.digest) {
                let file = input
                    .snapshot
                    .source
                    .files
                    .iter()
                    .find(|file| {
                        file.path == asset.path && file.bytes.len() as u64 == asset.blob.byte_length
                    })
                    .ok_or_else(|| {
                        failure(
                            c::DomainViolationCode::MissingFixedBytes,
                            "A candidate asset has no generated or frozen source bytes.",
                        )
                    })?;
                if asset.blob.digest.domain().as_str() != "migra/blob/1/raw-sha256"
                    || self
                        .backend
                        .digest_bytes(asset.blob.digest.domain(), &file.bytes)?
                        != asset.blob.digest
                {
                    return Err(failure(
                        c::DomainViolationCode::DigestMismatch,
                        "A frozen source asset does not match its declared blob.",
                    ));
                }
                blobs.insert(
                    asset.blob.digest.clone(),
                    c::BlobBytes {
                        reference: asset.blob.clone(),
                        bytes: file.bytes.clone(),
                    },
                );
            }
        }
        let total = blobs
            .values()
            .try_fold(0u64, |sum, blob| sum.checked_add(blob.bytes.len() as u64))
            .ok_or_else(|| {
                failure(
                    c::DomainViolationCode::BudgetExceeded,
                    "Assembly byte accounting overflowed.",
                )
            })?;
        if total > max_bytes || blobs.len() as u64 > max_objects {
            return Err(failure(
                c::DomainViolationCode::BudgetExceeded,
                "Assembly blob bytes exceed their declared budget.",
            ));
        }
        entries.sort_by(|left, right| {
            (&left.output_pointer.0, &left.source_path.0)
                .cmp(&(&right.output_pointer.0, &right.source_path.0))
        });
        let references = |values: BTreeSet<c::ArtifactRef>| {
            values
                .iter()
                .map(semantic_json::artifact_ref)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| {
                    failure(
                        c::DomainViolationCode::InvalidShape,
                        "A retained reference cannot be encoded.",
                    )
                })
        };
        let provenance = w::domain::CompilationProvenance {
            format_version: 1,
            entries,
            inputs: references(retained)?,
            observations: references(observations)?,
            boundaries: boundaries
                .into_iter()
                .map(|value| w::domain::Name(value.as_str().into()))
                .collect(),
        };
        let (provenance, _) = self.backend.encode(
            "migra.provenance",
            serde_json::to_value(provenance).map_err(|_| {
                failure(
                    c::DomainViolationCode::InvalidShape,
                    "Provenance cannot be encoded.",
                )
            })?,
        )?;
        let manifest = c::CandidateManifest {
            kind: c::CandidateKind::MigraCandidate,
            candidate_version: StandardScalars.positive_int(1).unwrap(),
            context: recipe.context.clone(),
            ir,
            source,
            source_digest: input.snapshot.source.source_digest.clone(),
            lock: input.snapshot.lock.artifact.clone(),
            compiler: input.snapshot.lock.compiler.clone(),
            writer_attempt: input.writer_attempt,
            base_candidate: input.snapshot.base_candidate.clone(),
            schemas: input.snapshot.lock.schemas.roots.clone(),
            assets: assets.into_values().collect(),
            provenance,
        };
        let (candidate, _) = self
            .backend
            .project(c::FixedProjection::Candidate(&manifest))?;
        let bundle = c::CandidateBundle {
            manifest,
            candidate,
            ir: recipe,
            blobs: blobs.into_values().collect(),
        };
        let policy = c::ValidationPolicy {
            validator: self.policy.validator.clone(),
            lock_schema: self.policy.lock_schema.clone(),
            recipe_schema: self.policy.recipe_schema.clone(),
            candidate_schema: self.policy.candidate_schema.clone(),
            source_budget: self.policy.source_budget.clone(),
        };
        c::StandardDomainSemantics::new(self.backend, policy)?.validate_candidate(
            bundle.clone(),
            c::CandidateValidationInput::SourceCompilation {
                snapshot: Box::new(input.snapshot),
            },
        )?;
        Ok(bundle)
    }
}
impl<D, E> CandidateAssembler for BuiltinAssembler<'_, D, E>
where
    D: Fn(&c::Diagnostics) -> Result<w::domain::Diagnostics, SemanticBridgeError> + Send + Sync,
    E: Fn(c::DomainViolation) -> PortError + Send + Sync,
{
    fn assemble(&self, input: AssemblyInput) -> Result<c::CandidateBundle, PortError> {
        self.assemble_checked(input).map_err(&self.errors)
    }
}
