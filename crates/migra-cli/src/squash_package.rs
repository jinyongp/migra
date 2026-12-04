//! Build and independently reconstruct preservation packages from fixed originals.
use crate::{
    build_artifacts as objects, initialization_command::Publications, squash_history::Range,
};
use migra_adapter_postgres::{
    payload::{CREATE_ADD_RULE, PayloadCodec},
    sql::SqlBuildLimits,
};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, OpaqueId,
    cli::{SquashMode, SquashOriginalRecord},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain as d,
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, SquashSemantics, StandardScalars};
use migra_store::management::LocalManagementStore;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) struct Package {
    pub manifest: FrozenProtocolArtifact,
    pub graph: FrozenProtocolArtifact,
    pub support: FrozenProtocolArtifact,
    pub versions: Vec<SquashOriginalRecord>,
    pub routes: Vec<(String, FrozenProtocolArtifact)>,
    pub bootstrap: Vec<FrozenProtocolArtifact>,
}

struct PackageFacts<'a> {
    originals: c::SquashOriginalFacts,
    bootstrap: Option<&'a crate::squash_bootstrap::Bootstrap>,
}
impl c::SquashEvidenceVerifier for PackageFacts<'_> {
    fn originals(
        &self,
        _: &c::SquashManifest,
        _: &[c::ArtifactRef],
        _: &[c::ValidationProof],
    ) -> Result<c::SquashOriginalFacts, c::DomainViolation> {
        let facts = &self.originals;
        Ok(c::SquashOriginalFacts {
            operations: facts.operations.clone(),
            obligations: facts.obligations.clone(),
            required_originals: facts.required_originals.clone(),
            available_assets: facts.available_assets.clone(),
            lineage: facts.lineage.clone(),
            boundaries: facts.boundaries.clone(),
            source_catalog_revision: facts.source_catalog_revision.clone(),
        })
    }
    fn preserves_boundary(
        &self,
        boundary: &c::PreservedBoundary,
        application: &c::RewriteApplication,
    ) -> bool {
        self.bootstrap
            .is_some_and(|bootstrap| bootstrap.preserves_boundary(boundary, application))
    }
    fn selection(
        &self,
        _: &c::SquashManifest,
        _: &[c::Evidence],
    ) -> Result<c::SquashSelectionFacts, c::DomainViolation> {
        Err(unavailable())
    }
    fn transition(
        &self,
        _: &c::SquashCatalogTransition,
    ) -> Result<c::SquashTransitionFacts, c::DomainViolation> {
        Err(unavailable())
    }
}

fn unavailable() -> c::DomainViolation {
    c::DomainViolation {
        code: c::DomainViolationCode::MissingFixedBytes,
        diagnostics: vec![],
    }
}

fn name(value: impl Into<String>) -> c::Name {
    StandardScalars
        .name(value.into())
        .expect("fixed package naming rule")
}

pub(crate) async fn build<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    range: &Range,
    id: &OpaqueId,
    mode: SquashMode,
    call: &CallContext,
    publications: &Publications,
) -> Result<Package, PortError> {
    let bad = || publications.error(ErrorCode::IntegrityFailed, "squash.original-closure");
    let conflict = || publications.error(ErrorCode::Conflict, "squash.packaging-boundary");
    if range.originals.len() > 128 {
        return Err(publications.error(ErrorCode::BudgetExceeded, "squash.range-size"));
    }
    let original = range.originals.first().ok_or_else(conflict)?;
    let versions = range
        .originals
        .iter()
        .map(|source| SquashOriginalRecord {
            plan: source.plan.clone(),
            receipt: source.receipt.clone(),
        })
        .collect::<Vec<_>>();
    let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
    let graph = freeze(
        "migra.data",
        serde_json::json!({ "kind":"migra.original_squash_range", "history":range.history,
        "source_catalog_revision":range.source_revision, "versions": versions }),
    )?;
    let mut policy = serde_json::json!({
        "kind":"migra.squash_support", "mode":"preserve_original",
        "originals_required":true, "can_replace_target_history":false, "retire_requires_evidence":true
    });
    if mode != SquashMode::Package {
        policy["bootstrap_review"] =
            bootstrap_review(registry, stores, range, call, publications).await?;
    }
    let bootstrap = if mode == SquashMode::Bootstrap {
        let review = &policy["bootstrap_review"];
        if !review["atomic_source"].is_object()
            || !is_initial_atomic_source(registry, stores, range, call, publications).await?
        {
            return Err(publications.error(ErrorCode::Unsupported, "squash.rewrite-profile"));
        }
        let value = review["replacement"].clone();
        policy["mode"] = serde_json::json!("bootstrap");
        policy["bootstrap_review"]["reason"] =
            serde_json::json!("The bootstrap replacement requires an isolated empty target.");
        Some(
            crate::squash_bootstrap::construct(
                registry,
                stores,
                original,
                id,
                value,
                call,
                publications,
            )
            .await?,
        )
    } else {
        None
    };
    let support = freeze("migra.data", policy)?;
    let reference = |value: &w::ArtifactRef| w::raw_core::artifact(value).map_err(|_| bad());
    let profile = w::raw_core::runtime_profile(&original.execution.admission_target.profile)
        .map_err(|_| bad())?;
    let source_revision = w::raw_core::revision(&range.source_revision).map_err(|_| bad())?;
    let mut required = BTreeSet::new();
    let mut compiler = None;
    let mut schemas = BTreeMap::new();
    let mut operations = Vec::new();
    let mut preserved = Vec::new();
    let mut boundaries = Vec::new();
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut obligations = Vec::new();
    let mut recipes = Vec::new();
    let mut lineage = Vec::new();
    let mut reverse = Vec::new();
    let mut schema_scope = None;
    for (index, item) in range.originals.iter().enumerate() {
        if item.execution.admission_target.profile != original.execution.admission_target.profile
            || item.manifest.bindings.len() != 1
            || schema_scope
                .as_ref()
                .is_some_and(|scope| scope != &item.manifest.bindings[0].selector.value)
        {
            return Err(conflict());
        }
        schema_scope = Some(item.manifest.bindings[0].selector.value.clone());
        let ArtifactDocument::Candidate(candidate) = objects::document(
            stores,
            registry,
            &item.manifest.candidate,
            call,
            publications,
        )
        .await?
        else {
            return Err(conflict());
        };
        let d::CandidateContext::Graph {
            project_id,
            graph_id,
        } = &candidate.context
        else {
            return Err(conflict());
        };
        if project_id != &range.history.project_id || graph_id != &range.history.graph_id {
            return Err(conflict());
        }
        let ArtifactDocument::Ir(recipe) =
            objects::document(stores, registry, &candidate.ir, call, publications).await?
        else {
            return Err(bad());
        };
        if *recipe != item.execution.recipe {
            return Err(bad());
        }
        let ArtifactDocument::PostgresPlanObservation(observation) =
            objects::document(stores, registry, &item.manifest.policy, call, publications).await?
        else {
            return Err(conflict());
        };
        let revision = item
            .record
            .authority_revision
            .as_ref()
            .map(w::raw_core::unsigned)
            .transpose()
            .map_err(|_| bad())?;
        if observation.target != item.execution.admission_target
            || w::raw_core::unsigned(&observation.authority_revision)
                .map_err(|_| bad())?
                .checked_add(1)
                != revision
        {
            return Err(conflict());
        }
        let exact_compiler = w::raw_core::component(&candidate.compiler).map_err(|_| bad())?;
        if compiler
            .as_ref()
            .is_some_and(|compiler| compiler != &exact_compiler)
        {
            return Err(conflict());
        }
        compiler = Some(exact_compiler);
        for schema in &candidate.schemas {
            let fixed = w::raw_core::schema(schema).map_err(|_| bad())?;
            let key = (fixed.id.clone(), fixed.revision.clone());
            if schemas
                .insert(key, fixed.clone())
                .is_some_and(|prior| prior != fixed)
            {
                return Err(conflict());
            }
        }
        let candidate_ref = reference(&item.manifest.candidate)?;
        let recipe_ref = reference(&candidate.ir)?;
        let plan = reference(&item.plan)?;
        let receipt = reference(&item.receipt)?;
        let policy = reference(&item.manifest.policy)?;
        required.extend([
            candidate_ref.clone(),
            recipe_ref.clone(),
            plan.clone(),
            receipt.clone(),
            policy.clone(),
            reference(&item.record.runtime)?,
        ]);
        lineage.push(c::LeafLineage {
            leaf: candidate_ref.clone(),
            through: vec![],
        });
        recipes.push(recipe_ref.clone());
        let recipe = w::raw_core::recipe(
            &recipe,
            &mut w::raw_core::ValueBudget {
                nodes: 10_000,
                max_depth: 64,
                string_bytes: 1_048_576,
            },
        )
        .map_err(|_| bad())?;
        let steps = c::check_recipe_structure(&recipe).map_err(|_| conflict())?;
        let refs = steps
            .into_iter()
            .filter(|step| matches!(step.step, c::Step::Invoke(_) | c::Step::Assert(_)))
            .map(|step| c::OperationRef {
                candidate: candidate_ref.clone(),
                step: step.path,
            })
            .collect::<Vec<_>>();
        if refs.is_empty() {
            return Err(conflict());
        }
        let before = name(format!("state-{index}"));
        let after = name(format!("state-{}", index + 1));
        nodes.push(c::SquashGraphNode {
            id: before.clone(),
            artifact: plan.clone(),
            state: policy.clone(),
        });
        edges.push(c::SquashGraphEdge {
            id: name(format!("original-{}", index + 1)),
            from: before.clone(),
            to: after.clone(),
            recipe: recipe_ref,
        });
        if index + 1 == range.originals.len() {
            nodes.push(c::SquashGraphNode {
                id: after,
                artifact: plan.clone(),
                state: receipt.clone(),
            });
        }
        obligations.extend(
            recipe
                .obligations
                .iter()
                .map(|obligation| c::ObligationRef {
                    id: obligation.id.clone(),
                    revision: obligation.revision.clone(),
                }),
        );
        operations.extend(
            refs.iter()
                .cloned()
                .map(|source| c::SquashOperationMapping {
                    source,
                    disposition: c::SquashDisposition::Preserve,
                    replacement: vec![],
                    rule: None,
                    evidence: vec![receipt.clone()],
                }),
        );
        let barriers = [
            c::PreservedBoundaryKind::TransactionCommit,
            c::PreservedBoundaryKind::Lock,
            c::PreservedBoundaryKind::Authorization,
        ]
        .into_iter()
        .map(|kind| c::PreservedBoundary {
            kind,
            before: refs.clone(),
            after: vec![],
            contract: plan.clone(),
        })
        .collect::<Vec<_>>();
        boundaries.extend(barriers.iter().cloned());
        preserved.push(c::PreservedSegment {
            original: refs,
            reason: name("retained-original-transaction"),
            boundaries: barriers,
        });
        for original_reverse in recipe.reverse {
            required.insert(original_reverse.recipe.clone());
            required.extend(original_reverse.retained_assets.iter().cloned());
            reverse.push(c::SquashReverseCheckpoint {
                entry_id: before.clone(),
                state: policy.clone(),
                recipe: original_reverse.clone(),
                required_originals: vec![plan.clone(), candidate_ref.clone(), receipt.clone()],
                required_data: original_reverse.retained_assets.clone(),
                eligibility: original_reverse.prerequisites,
                evidence: vec![receipt.clone()],
            });
        }
    }
    let mut available = Vec::new();
    for asset in &required {
        let wire = w::semantic_json::artifact_ref(asset).map_err(|_| bad())?;
        objects::read(stores, &wire, call, publications).await?;
        available.push(asset.clone());
    }
    let mut obligation_keys = BTreeSet::new();
    obligations.retain(|obligation| {
        obligation_keys.insert((obligation.id.clone(), obligation.revision.clone()))
    });
    let originals = lineage
        .iter()
        .map(|leaf| leaf.leaf.clone())
        .collect::<Vec<_>>();
    let entries = nodes
        .iter()
        .take(recipes.len())
        .enumerate()
        .map(|(index, node)| {
            Ok(c::SquashEntry {
                id: node.id.clone(),
                condition: c::SquashEntryCondition {
                    structure: node.state.clone(),
                    required_obligations: vec![],
                    required_receipts: range.originals[..index]
                        .iter()
                        .map(|item| reference(&item.receipt))
                        .collect::<Result<_, _>>()?,
                    predicates: vec![],
                    active_or_unknown_effects: c::ActiveEffectPolicy::RequireReconciliation,
                    empty_target: false,
                },
                route: c::SquashRoute::OriginalContinue {
                    recipes: recipes[index..].to_vec(),
                },
                obligations: obligations
                    .iter()
                    .cloned()
                    .map(|source| c::SquashObligationMapping {
                        source,
                        replacement: None,
                        mode: c::ObligationMappingMode::PreserveOriginal,
                        predicate: None,
                        evidence: vec![],
                    })
                    .collect(),
                required_inputs: vec![],
                profile: profile.clone(),
            })
        })
        .collect::<Result<Vec<_>, PortError>>()?;
    let mut manifest = c::SquashManifest {
        kind: c::SquashKind::MigraSquash,
        format_version: StandardScalars.positive_int(1).map_err(|_| bad())?,
        squash_id: w::raw_core::identity(id).map_err(|_| bad())?,
        source_graph: reference(graph.artifact())?,
        source_catalog_revision: source_revision.clone(),
        source_artifacts: originals.clone(),
        parent_squashes: vec![],
        leaf_lineage: lineage.clone(),
        range: c::SquashGraphRange {
            entries: BTreeSet::from([name("state-0")]),
            exits: BTreeSet::from([name(format!("state-{}", recipes.len()))]),
            retained_internal_goals: nodes
                .iter()
                .take(recipes.len())
                .skip(1)
                .map(|node| node.id.clone())
                .collect(),
            nodes,
            edges,
            external_dependencies: vec![],
        },
        operations,
        entries,
        rewrites: vec![],
        preserved_segments: preserved,
        reverse_checkpoints: reverse,
        support_policy: reference(support.artifact())?,
        compiler: compiler.ok_or_else(conflict)?,
        profiles: vec![profile],
        schemas: schemas.into_values().collect(),
        retained_assets: available.clone(),
        provenance: reference(graph.artifact())?,
    };
    let mut facts = c::SquashOriginalFacts {
        operations: manifest
            .operations
            .iter()
            .map(|map| map.source.clone())
            .collect(),
        obligations,
        required_originals: required.into_iter().collect(),
        available_assets: available,
        lineage,
        boundaries,
        source_catalog_revision: source_revision,
    };
    let rules = if let Some(bootstrap) = &bootstrap {
        bootstrap.describe(&mut manifest, &mut facts, publications)?
    } else {
        vec![]
    };
    let validated = c::StandardSquashSemantics::new(
        PackageFacts {
            originals: facts,
            bootstrap: bootstrap.as_ref(),
        },
        c::SquashLimits {
            max_items: 100_000,
            max_references: 100_000,
            max_payload_nodes: 100_000,
            max_payload_depth: 64,
            max_payload_bytes: 1_048_576,
        },
        rules,
    )
    .validate_squash(manifest, originals, vec![])
    .map_err(|_| conflict())?;
    let wire = w::semantic_json::squash_package(validated.get()).map_err(|_| bad())?;
    let mut routes = Vec::new();
    for entry in &wire.entries {
        routes.push((
            entry.id.0.clone(),
            freeze(
                "migra.data",
                serde_json::to_value(&entry.route).map_err(|_| bad())?,
            )?,
        ));
    }
    let manifest = freeze(
        "migra.squash",
        serde_json::to_value(wire).map_err(|_| bad())?,
    )?;
    Ok(Package {
        manifest,
        graph,
        support,
        versions,
        routes,
        bootstrap: bootstrap.map_or_else(Vec::new, |bootstrap| bootstrap.documents),
    })
}

async fn bootstrap_review<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    range: &Range,
    call: &CallContext,
    publications: &Publications,
) -> Result<serde_json::Value, PortError> {
    let evidence = |reason: &str| {
        serde_json::json!({
            "rule": CREATE_ADD_RULE, "rule_version": 1, "reason": reason, "executable": false,
        })
    };
    let (steps, atomic_origin) = match range.originals.as_slice() {
        [original] => match atomic_pair(original) {
            Some(steps) => ([(original, steps[0]), (original, steps[1])], Some(original)),
            None => return Ok(evidence("requires_two_original_operations")),
        },
        [first, second] => {
            let ([d::Step::Invoke(create)], [d::Step::Invoke(add)]) = (
                first.execution.recipe.steps.as_slice(),
                second.execution.recipe.steps.as_slice(),
            ) else {
                return Ok(evidence("original_operation_boundary"));
            };
            ([(first, create.as_ref()), (second, add.as_ref())], None)
        }
        _ => return Ok(evidence("requires_two_original_operations")),
    };
    let mut inputs = Vec::with_capacity(2);
    for (original, step) in steps {
        let recipe = &original.execution.recipe;
        if !recipe.inputs.is_empty()
            || !recipe.secrets.is_empty()
            || !recipe.obligations.is_empty()
            || !recipe.reverse.is_empty()
            || !original.manifest.obligations.is_empty()
            || (atomic_origin.is_none() && !step.header.needs.is_empty())
            || !step.operation.payload.bindings.is_empty()
            || step.operation.r#type.0 != "postgresql.schema.transactional"
            || step.operation.version.0 != 1
            || step.operation.output.is_some()
        {
            return Ok(evidence("original_obligation_or_boundary"));
        }
        let template = &step.operation.payload.template;
        let bytes = objects::read(stores, template, call, publications).await?;
        let fixed = ProtocolCodec::new(registry)
            .verify_artifact(template, &bytes, objects::limits())
            .map_err(|_| {
                publications.error(ErrorCode::IntegrityFailed, "squash.bootstrap-payload")
            })?;
        if !matches!(fixed.value, ArtifactDocument::Data(_)) {
            return Ok(evidence("requires_fixed_typed_payload"));
        }
        inputs.push((template, bytes));
    }
    let replacement = PayloadCodec
        .fold_bootstrap_table(
            &inputs[0].1,
            &inputs[1].1,
            objects::limits(),
            SqlBuildLimits {
                statement_bytes: 65_536,
                columns: 1_600,
            },
        )
        .map_err(|_| publications.error(ErrorCode::IntegrityFailed, "squash.bootstrap-payload"))?;
    let Some(replacement) = replacement else {
        return Ok(evidence("rule_does_not_match"));
    };
    let mut review = evidence("empty_isolated_entry_and_boundary_proof_required");
    review["inputs"] = serde_json::json!([inputs[0].0, inputs[1].0]);
    review["replacement"] = replacement;
    if let Some(original) = atomic_origin {
        review["reason"] = serde_json::json!(
            "The original pair committed in one transaction. Bootstrap still requires proof of an isolated empty target."
        );
        review["atomic_source"] = serde_json::json!({
            "plan": original.plan,
            "receipt": original.receipt,
            "authority_revision": original.record.authority_revision,
        });
    }
    Ok(review)
}

pub(crate) async fn is_initial_atomic_source<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    range: &Range,
    call: &CallContext,
    publications: &Publications,
) -> Result<bool, PortError> {
    let [original] = range.originals.as_slice() else {
        return Ok(false);
    };
    let Some(steps) = atomic_pair(original) else {
        return Ok(false);
    };
    // Revision one is the authority initialization, so revision two is the
    // only original effect that did not depend on a preceding writer.
    if original
        .record
        .authority_revision
        .as_ref()
        .map(|value| value.0.as_str())
        != Some("2")
        || steps.iter().any(|step| !step.operation.effects.is_empty())
    {
        return Ok(false);
    }
    let ArtifactDocument::Candidate(candidate) = objects::document(
        stores,
        registry,
        &original.manifest.candidate,
        call,
        publications,
    )
    .await?
    else {
        return Err(publications.error(ErrorCode::IntegrityFailed, "squash.original-closure"));
    };
    Ok(candidate.base_candidate.is_none())
}

pub(crate) fn atomic_pair(
    original: &crate::squash_history::Original,
) -> Option<[&d::InvokeStep; 2]> {
    use w::execution::{AtomicMember, ExecutionUnit, UnitTemplate};
    let [d::Step::Atomic(group)] = original.execution.recipe.steps.as_slice() else {
        return None;
    };
    let [
        d::AtomicMemberStep::Invoke(first),
        d::AtomicMemberStep::Invoke(second),
    ] = group.steps.as_slice()
    else {
        return None;
    };
    let [planned] = original.execution.units.as_slice() else {
        return None;
    };
    let UnitTemplate::Fixed {
        unit: ExecutionUnit::AtomicGroup {
            members,
            resource_name,
        },
        effect_id,
    } = &planned.template
    else {
        return None;
    };
    let [
        AtomicMember::Invoke { operation: create },
        AtomicMember::Invoke { operation: add },
    ] = members.as_slice()
    else {
        return None;
    };
    (planned.step.0.as_slice() == std::slice::from_ref(&group.header.id)
        && planned.needs.is_empty()
        && group.header.needs.is_empty()
        && group.bindings.is_empty()
        && group.outputs.is_empty()
        && &group.resource == resource_name
        && first.header.needs.is_empty()
        && second.header.needs.as_slice() == std::slice::from_ref(&first.header.id)
        && &first.operation.resource == resource_name
        && &second.operation.resource == resource_name
        && create.operation == first.operation
        && add.operation == second.operation
        && original.record.effect_id.as_ref() == Some(effect_id)
        && original.record.authority_revision.is_some())
    .then_some([first.as_ref(), second.as_ref()])
}
