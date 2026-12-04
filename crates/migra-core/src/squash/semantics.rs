//! R0 preserves originals. Initial R1 is an exact allowlisted, evidenced rewrite
//! for declared empty bootstrap entries; no arbitrary SQL equivalence inference.
use super::*;
use std::collections::BTreeMap;

pub struct SquashOriginalFacts {
    pub operations: Vec<OperationRef>,
    pub obligations: Vec<ObligationRef>,
    pub required_originals: Vec<ArtifactRef>,
    pub available_assets: Vec<ArtifactRef>,
    pub lineage: Vec<LeafLineage>,
    pub boundaries: Vec<PreservedBoundary>,
    pub source_catalog_revision: Revision,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SquashEntryVerdict {
    Eligible,
    Ineligible,
    Unknown,
}
pub struct SquashEntryEligibility {
    pub id: Name,
    pub verdict: SquashEntryVerdict,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SquashEffectState {
    Quiescent,
    ActiveOrUnknown,
    NotChecked,
}
pub struct SquashSelectionFacts {
    pub effects: SquashEffectState,
    pub entries: Vec<SquashEntryEligibility>,
    /// Comes from the original bound request/support policy, never first-match.
    pub explicit_entry: Option<Name>,
}
pub struct SquashTransitionFacts {
    pub observed_catalog_revision: Revision,
    pub verification: Vec<ArtifactRef>,
}
/// Trusted fixed-memory facts from exact source/schema/proof bytes and scoped
/// observations. Authenticate original graph/operation/obligation inventories,
/// recursive lineage, exact validator issuers and every allowed rewrite's typed
/// preconditions, boundaries and eligibility. Current target/incarnation/scope,
/// receipts, empty-target and predicate truth require real authenticated facts;
/// no receipt is created by interpreting a mapping or a Satisfied DTO.
/// Transition checks authenticate current catalog/support policy, verification
/// scope and retirement/retention conditions. No method dispatches target work,
/// performs I/O or treats future archive availability as proven.
pub trait SquashEvidenceVerifier {
    fn originals(
        &self,
        manifest: &SquashManifest,
        originals: &[ArtifactRef],
        proofs: &[ValidationProof],
    ) -> Result<SquashOriginalFacts, DomainViolation>;
    /// A rule-specific verifier may prove that a replacement retains an
    /// enclosing boundary of the original segment.
    fn preserves_boundary(
        &self,
        _boundary: &PreservedBoundary,
        _application: &RewriteApplication,
    ) -> bool {
        false
    }
    fn selection(
        &self,
        manifest: &SquashManifest,
        facts: &[Evidence],
    ) -> Result<SquashSelectionFacts, DomainViolation>;
    fn transition(
        &self,
        transition: &SquashCatalogTransition,
    ) -> Result<SquashTransitionFacts, DomainViolation>;
}
pub struct SquashLimits {
    /// Aggregate collection/traversal work, including rewrite matching.
    pub max_items: usize,
    pub max_references: usize,
    pub max_payload_nodes: usize,
    pub max_payload_depth: usize,
    pub max_payload_bytes: usize,
}
pub struct StandardSquashSemantics<V> {
    verifier: V,
    limits: SquashLimits,
    /// Trusted host selection of exact initially supported R1 rule manifests.
    /// Empty means preserve-only packaging; repository metadata cannot add rules.
    rules: Vec<RewriteRule>,
}
impl<V> StandardSquashSemantics<V> {
    pub fn new(verifier: V, limits: SquashLimits, rules: Vec<RewriteRule>) -> Self {
        Self {
            verifier,
            limits,
            rules,
        }
    }
}
fn fail(code: DomainViolationCode, message: &str) -> DomainViolation {
    DomainViolation {
        code,
        diagnostics: vec![Diagnostic {
            code: StandardScalars
                .name(
                    if code == DomainViolationCode::BudgetExceeded {
                        "migra.input.budget_exceeded"
                    } else {
                        "migra.input.invalid_value"
                    }
                    .into(),
                )
                .expect("fixed code"),
            severity: Severity::Error,
            message: message.into(),
            path: Location::None,
            related: vec![],
            redacted_details: BTreeMap::new(),
        }],
    }
}
fn spend(left: &mut usize, count: usize) -> Result<(), DomainViolation> {
    *left = left.checked_sub(count).ok_or_else(|| {
        fail(
            DomainViolationCode::BudgetExceeded,
            "Squash validation exceeds its explicit budget.",
        )
    })?;
    Ok(())
}
fn operation_key(reference: &OperationRef) -> (&ArtifactRef, &StepPath) {
    (&reference.candidate, &reference.step)
}
fn obligation_key(reference: &ObligationRef) -> (&ObligationId, &Revision) {
    (&reference.id, &reference.revision)
}
fn unique_refs(values: &[ArtifactRef]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
}
struct Bounds {
    items: usize,
    references: usize,
    nodes: usize,
    depth: usize,
    bytes: usize,
}
impl Bounds {
    fn new(limits: &SquashLimits) -> Self {
        Self {
            items: limits.max_items,
            references: limits.max_references,
            nodes: limits.max_payload_nodes,
            depth: limits.max_payload_depth,
            bytes: limits.max_payload_bytes,
        }
    }
    fn refs(&mut self, values: &[ArtifactRef]) -> Result<(), DomainViolation> {
        spend(&mut self.references, values.len())?;
        Ok(())
    }
    fn expression(&mut self, expression: &ValueExpr) -> Result<(), DomainViolation> {
        spend(&mut self.nodes, 1)?;
        if let ValueExpr::Literal { value } = expression {
            let mut pending = vec![(value, 1usize)];
            while let Some((value, depth)) = pending.pop() {
                spend(&mut self.nodes, 1)?;
                if depth > self.depth {
                    return Err(fail(
                        DomainViolationCode::BudgetExceeded,
                        "A squash predicate value exceeds its nesting budget.",
                    ));
                }
                match value {
                    PublicValue::String(value) => spend(&mut self.bytes, value.len())?,
                    PublicValue::List(values) => {
                        if values.len().saturating_add(pending.len()) > self.nodes {
                            return Err(fail(
                                DomainViolationCode::BudgetExceeded,
                                "A squash predicate exceeds its node budget.",
                            ));
                        }
                        pending.extend(values.iter().map(|v| (v, depth + 1)));
                    }
                    PublicValue::Object(values) => {
                        if values.len().saturating_add(pending.len()) > self.nodes {
                            return Err(fail(
                                DomainViolationCode::BudgetExceeded,
                                "A squash predicate exceeds its node budget.",
                            ));
                        }
                        for (key, value) in values {
                            spend(&mut self.bytes, key.len())?;
                            pending.push((value, depth + 1));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
    fn payloads(&mut self, values: &[SchemaBoundPayload]) -> Result<(), DomainViolation> {
        spend(&mut self.items, values.len())?;
        for payload in values {
            self.payload(payload)?;
        }
        Ok(())
    }
    fn payload(&mut self, payload: &SchemaBoundPayload) -> Result<(), DomainViolation> {
        spend(&mut self.references, 1)?;
        for (pointer, expression) in &payload.bindings {
            spend(&mut self.bytes, pointer.as_str().len())?;
            self.expression(expression)?;
        }
        Ok(())
    }
    fn manifest(&mut self, manifest: &SquashManifest) -> Result<(), DomainViolation> {
        for count in [
            manifest.operations.len(),
            manifest.entries.len(),
            manifest.rewrites.len(),
            manifest.preserved_segments.len(),
            manifest.reverse_checkpoints.len(),
            manifest.leaf_lineage.len(),
            manifest.range.nodes.len(),
            manifest.range.edges.len(),
            manifest.range.entries.len(),
            manifest.range.exits.len(),
            manifest.range.retained_internal_goals.len(),
            manifest.profiles.len(),
            manifest.schemas.len(),
        ] {
            spend(&mut self.items, count)?;
        }
        for refs in [
            &manifest.source_artifacts,
            &manifest.parent_squashes,
            &manifest.retained_assets,
            &manifest.range.external_dependencies,
        ] {
            self.refs(refs)?;
        }
        for lineage in &manifest.leaf_lineage {
            self.refs(&lineage.through)?;
        }
        for mapping in &manifest.operations {
            spend(&mut self.items, mapping.replacement.len())?;
            self.refs(&mapping.evidence)?;
        }
        for entry in &manifest.entries {
            spend(&mut self.items, entry.obligations.len())?;
            spend(&mut self.items, entry.required_inputs.len())?;
            spend(&mut self.items, entry.condition.required_obligations.len())?;
            self.refs(&entry.condition.required_receipts)?;
            self.payloads(&entry.condition.predicates)?;
            for mapping in &entry.obligations {
                self.refs(&mapping.evidence)?;
                if let Some(predicate) = &mapping.predicate {
                    self.payload(predicate)?;
                }
            }
            for input in &entry.required_inputs {
                if let Some(value) = &input.default {
                    self.expression(value)?;
                }
            }
            match &entry.route {
                SquashRoute::OriginalContinue { recipes } => self.refs(recipes)?,
                SquashRoute::RecoverFirst { original_closure } => self.refs(original_closure)?,
                SquashRoute::Unsupported { diagnostics } => {
                    spend(&mut self.items, diagnostics.len())?
                }
                _ => {}
            }
        }
        for application in &manifest.rewrites {
            spend(&mut self.items, application.input.len())?;
            spend(&mut self.items, application.output.len())?;
            spend(&mut self.items, application.allowed_entries.len())?;
            self.payloads(&application.preconditions)?;
            self.refs(&application.evidence)?;
        }
        for segment in &manifest.preserved_segments {
            spend(&mut self.items, segment.original.len())?;
            spend(&mut self.items, segment.boundaries.len())?;
            for boundary in &segment.boundaries {
                spend(&mut self.items, boundary.before.len())?;
                spend(&mut self.items, boundary.after.len())?;
            }
        }
        for checkpoint in &manifest.reverse_checkpoints {
            self.refs(&checkpoint.required_originals)?;
            self.refs(&checkpoint.required_data)?;
            self.refs(&checkpoint.evidence)?;
            self.refs(&checkpoint.recipe.retained_assets)?;
            self.payloads(&checkpoint.recipe.prerequisites)?;
            self.payloads(&checkpoint.eligibility)?;
        }
        Ok(())
    }
}
impl<V: SquashEvidenceVerifier> SquashSemantics for StandardSquashSemantics<V> {
    fn validate_squash(
        &self,
        manifest: SquashManifest,
        originals: Vec<ArtifactRef>,
        proofs: Vec<ValidationProof>,
    ) -> Result<Validated<SquashManifest>, DomainViolation> {
        let mut bounds = Bounds::new(&self.limits);
        bounds.refs(&originals)?;
        spend(&mut bounds.items, proofs.len())?;
        spend(&mut bounds.items, self.rules.len())?;
        bounds.manifest(&manifest)?;
        for roots in [
            &originals,
            &manifest.source_artifacts,
            &manifest.parent_squashes,
        ] {
            if !unique_refs(roots) {
                return Err(fail(
                    DomainViolationCode::DuplicateIdentity,
                    "A squash source/parent identity set contains duplicates.",
                ));
            }
        }
        if manifest.format_version.get() != 1
            || manifest.source_artifacts.is_empty()
            || manifest.entries.is_empty()
            || manifest.range.nodes.is_empty()
            || manifest.range.entries.is_empty()
            || manifest.range.exits.is_empty()
        {
            return Err(fail(
                DomainViolationCode::InvalidShape,
                "Squash version 1 requires original sources and a finite nonempty graph/entry scope.",
            ));
        }
        if originals.iter().collect::<BTreeSet<_>>()
            != manifest.source_artifacts.iter().collect::<BTreeSet<_>>()
        {
            return Err(fail(
                DomainViolationCode::IdentityMismatch,
                "The squash changed its requested original source scope.",
            ));
        }
        let facts = self.verifier.originals(&manifest, &originals, &proofs)?;
        for count in [
            facts.operations.len(),
            facts.obligations.len(),
            facts.lineage.len(),
            facts.boundaries.len(),
        ] {
            spend(&mut bounds.items, count)?;
        }
        bounds.refs(&facts.required_originals)?;
        bounds.refs(&facts.available_assets)?;
        for leaf in &facts.lineage {
            bounds.refs(&leaf.through)?;
        }
        for boundary in &facts.boundaries {
            spend(&mut bounds.items, boundary.before.len())?;
            spend(&mut bounds.items, boundary.after.len())?;
        }
        if facts.source_catalog_revision != manifest.source_catalog_revision {
            return Err(fail(
                DomainViolationCode::StaleRevision,
                "The squash source catalog revision differs from the original observation.",
            ));
        }
        let source: BTreeSet<_> = facts.operations.iter().map(operation_key).collect();
        let obligations: BTreeSet<_> = facts.obligations.iter().map(obligation_key).collect();
        if source.len() != facts.operations.len() || obligations.len() != facts.obligations.len() {
            return Err(fail(
                DomainViolationCode::DuplicateIdentity,
                "The authenticated original inventory contains duplicate identities.",
            ));
        }
        let nodes: BTreeMap<_, _> = manifest.range.nodes.iter().map(|n| (&n.id, n)).collect();
        let mut edges = BTreeSet::new();
        if nodes.len() != manifest.range.nodes.len()
            || manifest
                .range
                .entries
                .iter()
                .chain(&manifest.range.exits)
                .chain(&manifest.range.retained_internal_goals)
                .any(|id| !nodes.contains_key(id))
        {
            return Err(fail(
                DomainViolationCode::UnresolvedReference,
                "The squash graph boundaries reference missing or duplicated nodes.",
            ));
        }
        for edge in &manifest.range.edges {
            if !edges.insert(&edge.id)
                || !nodes.contains_key(&edge.from)
                || !nodes.contains_key(&edge.to)
            {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "The squash graph edge has an ambiguous identity or missing endpoint.",
                ));
            }
        }
        // Source state graphs may contain reverse/self edges. Only replacement
        // and parent lineage must be acyclic; never impose a migration DAG here.
        let entries: BTreeMap<_, _> = manifest.entries.iter().map(|e| (&e.id, e)).collect();
        if entries.len() != manifest.entries.len() {
            return Err(fail(
                DomainViolationCode::DuplicateIdentity,
                "Squash entries require unique identities.",
            ));
        }
        let mut profiles = BTreeSet::new();
        if manifest.profiles.iter().any(|p| !profiles.insert(p)) {
            return Err(fail(
                DomainViolationCode::DuplicateIdentity,
                "The squash repeats a complete runtime profile.",
            ));
        }
        let mappings: BTreeMap<_, _> = manifest
            .operations
            .iter()
            .map(|m| (operation_key(&m.source), m))
            .collect();
        if mappings.len() != manifest.operations.len()
            || mappings.keys().copied().collect::<BTreeSet<_>>() != source
        {
            return Err(fail(
                DomainViolationCode::DuplicateIdentity,
                "Every original operation requires exactly one disposition.",
            ));
        }
        let mut retained: BTreeSet<_> = manifest
            .source_artifacts
            .iter()
            .chain(&manifest.parent_squashes)
            .chain(&manifest.retained_assets)
            .chain(&manifest.range.external_dependencies)
            .collect();
        for node in &manifest.range.nodes {
            retained.insert(&node.artifact);
            retained.insert(&node.state);
        }
        for edge in &manifest.range.edges {
            retained.insert(&edge.recipe);
        }
        for lineage in &manifest.leaf_lineage {
            retained.insert(&lineage.leaf);
            retained.extend(&lineage.through);
        }
        for entry in &manifest.entries {
            match &entry.route {
                SquashRoute::OriginalContinue { recipes } => retained.extend(recipes),
                SquashRoute::RecoverFirst { original_closure } => retained.extend(original_closure),
                _ => {}
            }
        }
        let available: BTreeSet<_> = facts.available_assets.iter().collect();
        if facts
            .required_originals
            .iter()
            .any(|v| !retained.contains(v) || !available.contains(v))
        {
            return Err(fail(
                DomainViolationCode::MissingFixedBytes,
                "The original recovery closure is not available and retained.",
            ));
        }
        let mut lineage = BTreeMap::new();
        for leaf in &manifest.leaf_lineage {
            if lineage.insert(&leaf.leaf, &leaf.through).is_some()
                || leaf.through.contains(&leaf.leaf)
                || !unique_refs(&leaf.through)
            {
                return Err(fail(
                    DomainViolationCode::DependencyCycle,
                    "Squash lineage repeats a leaf or contains itself.",
                ));
            }
        }
        let expected_lineage: BTreeMap<_, _> = facts
            .lineage
            .iter()
            .map(|leaf| (&leaf.leaf, &leaf.through))
            .collect();
        if expected_lineage.len() != facts.lineage.len() || lineage != expected_lineage {
            return Err(fail(
                DomainViolationCode::IdentityMismatch,
                "The squash lineage differs from its authenticated original leaves.",
            ));
        }
        for goal in &manifest.range.retained_internal_goals {
            let state = &nodes[goal].state;
            if !manifest.entries.iter().any(|entry| {
                &entry.condition.structure == state
                    && !matches!(entry.route, SquashRoute::Unsupported { .. })
            }) {
                return Err(fail(
                    DomainViolationCode::ScopeViolation,
                    "An externally retained internal graph goal lost its supported entry.",
                ));
            }
        }
        for entry in &manifest.entries {
            if !profiles.contains(&entry.profile) {
                return Err(fail(
                    DomainViolationCode::IdentityMismatch,
                    "The entry does not use a complete declared runtime profile.",
                ));
            }
            let mapped: BTreeSet<_> = entry
                .obligations
                .iter()
                .map(|m| obligation_key(&m.source))
                .collect();
            if mapped.len() != entry.obligations.len()
                || !mapped.is_subset(&obligations)
                || (!matches!(entry.route, SquashRoute::Unsupported { .. })
                    && mapped != obligations)
            {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "Every supported entry must map each original obligation revision exactly once.",
                ));
            }
            let required: BTreeSet<_> = entry
                .condition
                .required_obligations
                .iter()
                .map(obligation_key)
                .collect();
            if required.len() != entry.condition.required_obligations.len()
                || !required.is_subset(&obligations)
            {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "An entry condition repeats or invents an original obligation revision.",
                ));
            }
            let inputs: BTreeSet<_> = entry.required_inputs.iter().map(|i| &i.name).collect();
            if inputs.len() != entry.required_inputs.len() {
                return Err(fail(
                    DomainViolationCode::DuplicateIdentity,
                    "Entry inputs require distinct names.",
                ));
            }
            match &entry.route {
                SquashRoute::OriginalContinue { recipes }
                    if recipes.is_empty() || recipes.iter().any(|v| !available.contains(v)) =>
                {
                    return Err(fail(
                        DomainViolationCode::MissingFixedBytes,
                        "The original continuation recipes are not available.",
                    ));
                }
                SquashRoute::RecoverFirst { original_closure }
                    if facts
                        .required_originals
                        .iter()
                        .any(|v| !original_closure.contains(v)) =>
                {
                    return Err(fail(
                        DomainViolationCode::MissingFixedBytes,
                        "Recovery-first must keep the original recovery closure.",
                    ));
                }
                SquashRoute::Bootstrap { .. } if !entry.condition.empty_target => {
                    return Err(fail(
                        DomainViolationCode::IdentityMismatch,
                        "Bootstrap requires an explicit empty-target condition.",
                    ));
                }
                SquashRoute::Unsupported { diagnostics } if diagnostics.is_empty() => {
                    return Err(fail(
                        DomainViolationCode::InvalidShape,
                        "An unsupported entry must explain its missing contract.",
                    ));
                }
                _ => {}
            }
            for mapping in &entry.obligations {
                match mapping.mode {
                    ObligationMappingMode::CurrentPredicate if mapping.predicate.is_none() => {
                        return Err(fail(
                            DomainViolationCode::UnresolvedReference,
                            "Current-state satisfaction requires an explicit predicate.",
                        ));
                    }
                    ObligationMappingMode::OriginalReceipt if mapping.predicate.is_some() => {
                        return Err(fail(
                            DomainViolationCode::InvalidTransition,
                            "A current predicate cannot stand in for an original execution receipt.",
                        ));
                    }
                    ObligationMappingMode::NotApplicableEmpty if !entry.condition.empty_target => {
                        return Err(fail(
                            DomainViolationCode::IdentityMismatch,
                            "An empty-only obligation exemption requires an empty-target entry.",
                        ));
                    }
                    ObligationMappingMode::BootstrapEvidence
                        if !entry.condition.empty_target
                            || !matches!(entry.route, SquashRoute::Bootstrap { .. })
                            || mapping.replacement.is_none() =>
                    {
                        return Err(fail(
                            DomainViolationCode::UnresolvedReference,
                            "Bootstrap obligation coverage requires its explicit new obligation and empty bootstrap route.",
                        ));
                    }
                    ObligationMappingMode::PreserveOriginal
                        if mapping
                            .replacement
                            .as_ref()
                            .is_some_and(|v| v != &mapping.source)
                            || mapping.predicate.is_some() =>
                    {
                        return Err(fail(
                            DomainViolationCode::IdentityMismatch,
                            "Preserving an original obligation cannot replace its identity or predicate.",
                        ));
                    }
                    _ => {}
                }
            }
        }
        for mapping in &manifest.operations {
            let replacements: BTreeSet<_> = mapping.replacement.iter().map(operation_key).collect();
            if replacements.len() != mapping.replacement.len() {
                return Err(fail(
                    DomainViolationCode::DuplicateIdentity,
                    "An operation replacement contains duplicate identities.",
                ));
            }
            match mapping.disposition {
                SquashDisposition::Preserve
                    if !mapping.replacement.is_empty() || mapping.rule.is_some() =>
                {
                    return Err(fail(
                        DomainViolationCode::IdentityMismatch,
                        "Preserve must keep the exact original operation identity.",
                    ));
                }
                SquashDisposition::Replace | SquashDisposition::Omit => {
                    let Some(rule) = &mapping.rule else {
                        return Err(fail(
                            DomainViolationCode::UnresolvedReference,
                            "Replacing or omitting an operation requires an exact rewrite rule.",
                        ));
                    };
                    if !self.rules.contains(rule)
                        || mapping.evidence.is_empty()
                        || (mapping.disposition == SquashDisposition::Replace
                            && (mapping.replacement.is_empty()
                                || replacements.contains(&operation_key(&mapping.source))))
                        || (mapping.disposition == SquashDisposition::Omit
                            && !mapping.replacement.is_empty())
                    {
                        return Err(fail(
                            DomainViolationCode::UnsupportedSemantics,
                            "The operation rewrite lacks an allowed rule, changed replacement and scoped evidence.",
                        ));
                    }
                    let scans = manifest
                        .rewrites
                        .iter()
                        .try_fold(0usize, |total, application| {
                            total.checked_add(application.output.len().saturating_add(1))
                        })
                        .and_then(|n| n.checked_mul(mapping.replacement.len().max(1)))
                        .ok_or_else(|| {
                            fail(
                                DomainViolationCode::BudgetExceeded,
                                "Rewrite matching exceeds its work budget.",
                            )
                        })?;
                    spend(&mut bounds.items, scans)?;
                    if !manifest.rewrites.iter().any(|application| {
                        &application.rule == rule
                            && application.input.contains(&mapping.source)
                            && mapping
                                .replacement
                                .iter()
                                .all(|replacement| application.output.contains(replacement))
                    }) {
                        return Err(fail(
                            DomainViolationCode::UnresolvedReference,
                            "The operation mapping has no matching original rewrite application.",
                        ));
                    }
                }
                _ => {}
            }
        }
        for application in &manifest.rewrites {
            if !self.rules.contains(&application.rule)
                || application.input.is_empty()
                || application.preconditions.is_empty()
                || application.allowed_entries.is_empty()
                || application.evidence.is_empty()
            {
                return Err(fail(
                    DomainViolationCode::UnsupportedSemantics,
                    "Initial rewrites require an exact allowed rule, typed preconditions, entries and evidence.",
                ));
            }
            let input: BTreeSet<_> = application.input.iter().map(operation_key).collect();
            let output: BTreeSet<_> = application.output.iter().map(operation_key).collect();
            if input.len() != application.input.len()
                || output.len() != application.output.len()
                || application.input.iter().any(|reference| {
                    mappings.get(&operation_key(reference)).is_none_or(|m| {
                        m.disposition == SquashDisposition::Preserve
                            || m.rule.as_ref() != Some(&application.rule)
                    })
                })
            {
                return Err(fail(
                    DomainViolationCode::IdentityMismatch,
                    "A rewrite application repeats or changes its original input mapping.",
                ));
            }
            let mapped_output: BTreeSet<_> = application
                .input
                .iter()
                .flat_map(|reference| &mappings[&operation_key(reference)].replacement)
                .map(operation_key)
                .collect();
            if output != mapped_output {
                return Err(fail(
                    DomainViolationCode::IdentityMismatch,
                    "A rewrite output differs from its original disposition mappings.",
                ));
            }
            for id in &application.allowed_entries {
                if entries.get(id).is_none_or(|entry| {
                    !entry.condition.empty_target
                        || !matches!(entry.route, SquashRoute::Bootstrap { .. })
                }) {
                    return Err(fail(
                        DomainViolationCode::ScopeViolation,
                        "Initial R1 rewrites are limited to declared empty bootstrap entries.",
                    ));
                }
            }
        }
        replacement_acyclic(&manifest.operations, &mut bounds.items)?;
        for segment in &manifest.preserved_segments {
            if segment.original.is_empty()
                || segment
                    .original
                    .iter()
                    .any(|r| !source.contains(&operation_key(r)))
            {
                return Err(fail(
                    DomainViolationCode::UnresolvedReference,
                    "A preserved segment must reference original operations.",
                ));
            }
            if segment.original.iter().any(|reference| {
                mappings[&operation_key(reference)].disposition != SquashDisposition::Preserve
            }) {
                return Err(fail(
                    DomainViolationCode::ScopeViolation,
                    "A preserved opaque segment cannot be rewritten or omitted.",
                ));
            }
        }
        for required in &facts.boundaries {
            let comparisons = manifest
                .preserved_segments
                .iter()
                .try_fold(0usize, |total, segment| {
                    total.checked_add(segment.boundaries.len())
                })
                .ok_or_else(|| {
                    fail(
                        DomainViolationCode::BudgetExceeded,
                        "Boundary matching exceeds its work budget.",
                    )
                })?;
            spend(&mut bounds.items, comparisons)?;
            if manifest
                .preserved_segments
                .iter()
                .flat_map(|s| &s.boundaries)
                .any(|b| b == required)
            {
                continue;
            }
            spend(&mut bounds.items, manifest.rewrites.len())?;
            if !manifest
                .rewrites
                .iter()
                .any(|application| self.verifier.preserves_boundary(required, application))
            {
                return Err(fail(
                    DomainViolationCode::ScopeViolation,
                    "A declared execution boundary was removed or changed.",
                ));
            }
        }
        for checkpoint in &manifest.reverse_checkpoints {
            if !entries.contains_key(&checkpoint.entry_id)
                || checkpoint.evidence.is_empty()
                || checkpoint
                    .required_originals
                    .iter()
                    .chain(&checkpoint.required_data)
                    .chain(&checkpoint.recipe.retained_assets)
                    .any(|v| !available.contains(v))
            {
                return Err(fail(
                    DomainViolationCode::MissingFixedBytes,
                    "A reverse checkpoint lacks its declared entry, original/data bytes or evidence.",
                ));
            }
        }
        Ok(Validated::checked(manifest))
    }
    fn select_squash_entry(
        &self,
        manifest: &Validated<SquashManifest>,
        facts: Vec<Evidence>,
    ) -> Result<Vec<SquashEntry>, DomainViolation> {
        let mut bounds = Bounds::new(&self.limits);
        spend(&mut bounds.items, facts.len())?;
        for fact in &facts {
            spend(&mut bounds.items, fact.coverage.required_facets.len())?;
        }
        let observed = self.verifier.selection(manifest.get(), &facts)?;
        spend(&mut bounds.items, observed.entries.len())?;
        let mut verdicts = BTreeMap::new();
        for entry in observed.entries {
            if verdicts.insert(entry.id, entry.verdict).is_some() {
                return Err(fail(
                    DomainViolationCode::DuplicateIdentity,
                    "Entry eligibility repeats an original entry.",
                ));
            }
        }
        if verdicts.len() != manifest.get().entries.len()
            || manifest
                .get()
                .entries
                .iter()
                .any(|e| !verdicts.contains_key(&e.id))
        {
            return Err(fail(
                DomainViolationCode::MissingFixedBytes,
                "Eligibility does not cover the complete declared entry scope.",
            ));
        }
        let recovery_only = observed.effects != SquashEffectState::Quiescent;
        let eligible: Vec<_> = manifest
            .get()
            .entries
            .iter()
            .filter(|entry| {
                verdicts[&entry.id] == SquashEntryVerdict::Eligible
                    && (!recovery_only || matches!(entry.route, SquashRoute::RecoverFirst { .. }))
                    && !matches!(entry.route, SquashRoute::Unsupported { .. })
                    && observed
                        .explicit_entry
                        .as_ref()
                        .is_none_or(|id| id == &entry.id)
            })
            .collect();
        if eligible.len() != 1 {
            return Err(fail(
                if recovery_only {
                    DomainViolationCode::UnresolvedEffect
                } else {
                    DomainViolationCode::UnsupportedSemantics
                },
                "No unique authenticated entry is selected; reconcile original effects or choose an explicit supported entry.",
            ));
        }
        Ok(vec![eligible[0].clone()])
    }
    fn validate_squash_transition(
        &self,
        transition: SquashCatalogTransition,
    ) -> Result<Validated<SquashCatalogRecord>, DomainViolation> {
        let mut bounds = Bounds::new(&self.limits);
        bounds.refs(&transition.evidence)?;
        bounds.refs(&transition.current.verification)?;
        let facts = self.verifier.transition(&transition)?;
        bounds.refs(&facts.verification)?;
        if facts.observed_catalog_revision != transition.expected_revision {
            return Err(fail(
                DomainViolationCode::StaleRevision,
                "The squash catalog revision changed; support-policy revision is a separate token.",
            ));
        }
        if transition.current.manifest.kind.as_str() != "migra.squash" {
            return Err(fail(
                DomainViolationCode::IdentityMismatch,
                "The catalog record does not identify a squash manifest.",
            ));
        }
        if transition.current.status == SquashCatalogStatus::Published
            && transition.current.verification.is_empty()
        {
            return Err(fail(
                DomainViolationCode::InvalidTransition,
                "A published squash requires its actual scoped verification.",
            ));
        }
        if transition.current.status == transition.next {
            return Ok(Validated::checked(transition.current));
        }
        if transition.current.status == SquashCatalogStatus::Retired
            || transition.next == SquashCatalogStatus::Prepared
            || transition.evidence.is_empty()
            || (transition.next == SquashCatalogStatus::Published && facts.verification.is_empty())
            || transition
                .current
                .verification
                .iter()
                .any(|v| !facts.verification.contains(v))
            || facts.verification.iter().any(|v| {
                !transition.current.verification.contains(v) && !transition.evidence.contains(v)
            })
        {
            return Err(fail(
                DomainViolationCode::InvalidTransition,
                "The squash transition reopens retired state, loses verification or lacks scoped evidence.",
            ));
        }
        let mut next = transition.current;
        next.status = transition.next;
        next.verification = facts.verification;
        Ok(Validated::checked(next))
    }
}
fn replacement_acyclic(
    mappings: &[SquashOperationMapping],
    budget: &mut usize,
) -> Result<(), DomainViolation> {
    let originals: BTreeSet<_> = mappings.iter().map(|m| operation_key(&m.source)).collect();
    let mut incoming = BTreeMap::new();
    let mut successors: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for source in &originals {
        incoming.insert(*source, 0usize);
    }
    for mapping in mappings
        .iter()
        .filter(|m| m.disposition != SquashDisposition::Preserve)
    {
        for replacement in &mapping.replacement {
            spend(budget, 1)?;
            if originals.contains(&operation_key(replacement)) {
                successors
                    .entry(operation_key(&mapping.source))
                    .or_default()
                    .push(operation_key(replacement));
                *incoming
                    .get_mut(&operation_key(replacement))
                    .expect("known original") += 1;
            }
        }
    }
    let mut ready: Vec<_> = incoming
        .iter()
        .filter_map(|(id, count)| (*count == 0).then_some(*id))
        .collect();
    let mut visited = 0usize;
    while let Some(id) = ready.pop() {
        visited += 1;
        if let Some(children) = successors.get(&id) {
            for child in children {
                let count = incoming.get_mut(child).expect("known replacement");
                *count -= 1;
                if *count == 0 {
                    ready.push(*child);
                }
            }
        }
    }
    if visited != originals.len() {
        return Err(fail(
            DomainViolationCode::DependencyCycle,
            "Operation replacement lineage contains a cycle.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
