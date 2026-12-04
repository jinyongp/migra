//! Fixed PostgreSQL bootstrap replacement and its original lineage.
use crate::{
    build_artifacts as objects, initialization_command::Publications, squash_history::Original,
    squash_package,
};
use migra_adapter_postgres::{
    payload::{CREATE_ADD_RULE, PayloadClass, PayloadCodec},
    sql::{SqlBuildLimits, matches_folded_table},
};
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w, ArtifactRef, OpaqueId,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, ContractId},
    domain as d,
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_store::management::LocalManagementStore;
use std::collections::BTreeSet;

const PROOF_KIND: &str = "migra.postgres_bootstrap_rewrite";
const ENTRY: &str = "empty-bootstrap";

pub(crate) struct Bootstrap {
    pub documents: Vec<FrozenProtocolArtifact>,
    candidate: c::ArtifactRef,
    rule: c::RewriteRule,
    precondition: c::SchemaBoundPayload,
    proof: c::ArtifactRef,
    original_plan: c::ArtifactRef,
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "squash.bootstrap-closure")
}

pub(crate) async fn construct<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    original: &Original,
    id: &OpaqueId,
    replacement: serde_json::Value,
    call: &CallContext,
    publications: &Publications,
) -> Result<Bootstrap, PortError> {
    let bad = || invalid(publications);
    let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
    let reference = |object: &FrozenProtocolArtifact| {
        w::raw_core::artifact(object.artifact()).map_err(|_| bad())
    };
    let [first, second] = squash_package::atomic_pair(original).ok_or_else(bad)?;
    let ArtifactDocument::Candidate(mut candidate) = objects::document(
        stores,
        registry,
        &original.manifest.candidate,
        call,
        publications,
    )
    .await?
    else {
        return Err(bad());
    };
    let templates = [first, second].map(|step| step.operation.payload.template.clone());
    let payload = freeze("migra.data", replacement)?;
    let decode = |bytes: &[u8]| {
        PayloadCodec
            .decode(
                PayloadClass::Transactional,
                bytes,
                objects::limits(),
                SqlBuildLimits {
                    statement_bytes: 65_536,
                    columns: 1_600,
                },
            )
            .map_err(|_| bad())
    };
    let source_first = decode(&objects::read(stores, &templates[0], call, publications).await?)?;
    let source_second = decode(&objects::read(stores, &templates[1], call, publications).await?)?;
    if !matches_folded_table([&source_first, &source_second], &decode(payload.bytes())?) {
        return Err(bad());
    }
    let rule = freeze(
        "migra.data",
        serde_json::json!({
            "kind": "migra.postgres_bootstrap_rule",
            "id": CREATE_ADD_RULE,
            "version": 1,
            "preserved": ["transaction_commit", "lock", "authorization", "table_reverse_witness"],
        }),
    )?;
    let precondition = freeze(
        "migra.data",
        serde_json::json!({
            "kind": "migra.postgres_bootstrap_precondition",
            "authority_revision": "1", "isolated_empty_database": true,
        }),
    )?;
    let proof = freeze(
        "migra.data",
        serde_json::json!({
            "kind": PROOF_KIND, "squash": id,
            "original_candidate": original.manifest.candidate,
            "original_plan": original.plan, "original_receipt": original.receipt,
            "original_runtime": original.record.runtime,
            "templates": templates, "replacement": payload.artifact(),
            "rule": rule.artifact(), "precondition": precondition.artifact(),
        }),
    )?;
    let mut step = first.clone();
    step.operation.payload.template = payload.artifact().clone();
    let mut recipe = original.execution.recipe.clone();
    recipe.steps = vec![d::Step::Invoke(Box::new(step))];
    let recipe = freeze("migra.ir", serde_json::to_value(recipe).map_err(|_| bad())?)?;
    candidate.ir = recipe.artifact().clone();
    candidate.provenance = proof.artifact().clone();
    let candidate = freeze(
        "migra.candidate",
        serde_json::to_value(candidate).map_err(|_| bad())?,
    )?;
    let schema = registry
        .contract(&ContractId {
            kind: "migra.data".into(),
            revision: 1,
        })
        .map_err(|_| bad())?;
    Ok(Bootstrap {
        candidate: reference(&candidate)?,
        rule: c::RewriteRule {
            id: name(CREATE_ADD_RULE),
            version: StandardScalars.positive_int(1).map_err(|_| bad())?,
            manifest: reference(&rule)?,
        },
        precondition: c::SchemaBoundPayload {
            schema: w::raw_core::schema(schema).map_err(|_| bad())?,
            template: reference(&precondition)?,
            bindings: Default::default(),
        },
        proof: reference(&proof)?,
        original_plan: w::raw_core::artifact(&original.plan).map_err(|_| bad())?,
        documents: vec![payload, rule, precondition, proof, recipe, candidate],
    })
}

impl Bootstrap {
    pub fn describe(
        &self,
        manifest: &mut c::SquashManifest,
        facts: &mut c::SquashOriginalFacts,
        publications: &Publications,
    ) -> Result<Vec<c::RewriteRule>, PortError> {
        let bad = || invalid(publications);
        let [first, _] = facts.operations.as_slice() else {
            return Err(bad());
        };
        let [original] = manifest.entries.as_slice() else {
            return Err(bad());
        };
        let [segment] = manifest.preserved_segments.as_slice() else {
            return Err(bad());
        };
        if segment
            .boundaries
            .iter()
            .map(|boundary| boundary.kind)
            .collect::<Vec<_>>()
            != [
                c::PreservedBoundaryKind::TransactionCommit,
                c::PreservedBoundaryKind::Lock,
                c::PreservedBoundaryKind::Authorization,
            ]
            || segment.boundaries != facts.boundaries
        {
            return Err(bad());
        }
        let replacement_step = first.step.segments().last().ok_or_else(bad)?.clone();
        let output = c::OperationRef {
            candidate: self.candidate.clone(),
            step: StandardScalars
                .step_path(vec![replacement_step])
                .map_err(|_| bad())?,
        };
        let mut entry = original.clone();
        entry.id = name(ENTRY);
        entry.condition.empty_target = true;
        entry.condition.predicates = vec![self.precondition.clone()];
        entry.route = c::SquashRoute::Bootstrap {
            candidate: self.candidate.clone(),
        };
        manifest.entries.push(entry);
        // Only the enclosing transaction, lock and authorization boundary is
        // preserved by this rule. The qualified source has no internal barrier.
        manifest.preserved_segments.clear();
        for mapping in &mut manifest.operations {
            mapping.disposition = c::SquashDisposition::Replace;
            mapping.rule = Some(self.rule.clone());
            mapping.replacement = vec![output.clone()];
            mapping.evidence.push(self.proof.clone());
        }
        manifest.rewrites.push(c::RewriteApplication {
            rule: self.rule.clone(),
            input: facts.operations.clone(),
            output: vec![output],
            preconditions: vec![self.precondition.clone()],
            allowed_entries: BTreeSet::from([name(ENTRY)]),
            preserved_contract: self.rule.manifest.clone(),
            evidence: vec![self.proof.clone()],
        });
        for document in &self.documents {
            let reference = w::raw_core::artifact(document.artifact()).map_err(|_| bad())?;
            manifest.retained_assets.push(reference.clone());
            facts.available_assets.push(reference);
        }
        Ok(vec![self.rule.clone()])
    }

    pub fn preserves_boundary(
        &self,
        boundary: &c::PreservedBoundary,
        application: &c::RewriteApplication,
    ) -> bool {
        matches!(
            boundary.kind,
            c::PreservedBoundaryKind::TransactionCommit
                | c::PreservedBoundaryKind::Lock
                | c::PreservedBoundaryKind::Authorization
        ) && boundary.contract == self.original_plan
            && boundary.before == application.input
            && boundary.after.is_empty()
            && application.rule == self.rule
            && application.preserved_contract == self.rule.manifest
            && application.evidence == [self.proof.clone()]
    }
}

fn name(value: &str) -> c::Name {
    StandardScalars
        .name(value.into())
        .expect("fixed bootstrap name")
}

pub(crate) struct Binding {
    pub package: ArtifactRef,
    pub original_candidate: ArtifactRef,
    pub templates: [ArtifactRef; 2],
    pub extent: ArtifactRef,
    pub profile: d::FixedRuntimeProfileRef,
}

pub(crate) fn route_candidate(manifest: &d::SquashManifest) -> Option<&ArtifactRef> {
    let mut candidates = manifest
        .entries
        .iter()
        .filter_map(|entry| match &entry.route {
            d::SquashRoute::Bootstrap { candidate } if entry.condition.empty_target => {
                Some(candidate)
            }
            _ => None,
        });
    candidates.next().filter(|_| candidates.next().is_none())
}

pub(crate) async fn binding<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reference: &ArtifactRef,
    candidate: &d::CandidateManifest,
    retained_execution: bool,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Binding>, PortError> {
    let document =
        objects::document(stores, registry, &candidate.provenance, call, publications).await?;
    let ArtifactDocument::Data(data) = document else {
        return Ok(None);
    };
    let data = serde_json::to_value(data).map_err(|_| invalid(publications))?;
    if data["kind"] != PROOF_KIND {
        return Ok(None);
    }
    let squash =
        serde_json::from_value(data["squash"].clone()).map_err(|_| invalid(publications))?;
    let (package, fixed, range) = crate::squash_command::bootstrap_route(
        registry,
        stores,
        &squash,
        retained_execution,
        call,
        publications,
    )
    .await?;
    let [original] = range.originals.as_slice() else {
        return Err(invalid(publications));
    };
    let [scope] = original.manifest.bindings.as_slice() else {
        return Err(invalid(publications));
    };
    if reference != &fixed {
        return Err(invalid(publications));
    }
    Ok(Some(Binding {
        package,
        original_candidate: original.manifest.candidate.clone(),
        templates: squash_package::atomic_pair(original)
            .ok_or_else(|| invalid(publications))?
            .map(|step| step.operation.payload.template.clone()),
        extent: scope.selector.value.clone(),
        profile: original.execution.admission_target.profile.clone(),
    }))
}

pub(crate) async fn require_settled<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    history: &w::HistoryKey,
    own_run: Option<&OpaqueId>,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    let retained = crate::history_query::status(
        registry,
        stores,
        call,
        &w::cli::FilterInput {
            selection: w::cli::SelectionInput {
                scope: Some(history.scope_id.clone()),
                graph: Some(history.graph_id.clone()),
                ..Default::default()
            },
            page: w::cli::PageInput {
                limit: Some(w::cli::PositiveLimit(128)),
                cursor: None,
            },
        },
        publications,
    )
    .await?;
    if !retained.scope.complete_for_requested_scope {
        return Err(publications.error(ErrorCode::Unavailable, "squash.bootstrap-history"));
    }
    if retained.items.iter().any(|row| {
        matches!(&row.history_key, w::Nullable::Value(key) if key == history)
            && (!row.unresolved_effects.is_empty()
                || row.active_runs.iter().any(|run| Some(run) != own_run))
    }) {
        return Err(publications.error(ErrorCode::Conflict, "squash.bootstrap-unresolved-effects"));
    }
    Ok(())
}
