use crate::*;
use std::collections::BTreeSet;

mod semantics;
pub use semantics::{
    SquashEffectState, SquashEntryEligibility, SquashEntryVerdict, SquashEvidenceVerifier,
    SquashLimits, SquashOriginalFacts, SquashSelectionFacts, SquashTransitionFacts,
    StandardSquashSemantics,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationRef {
    pub candidate: ArtifactRef,
    pub step: StepPath,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObligationRef {
    pub id: ObligationId,
    pub revision: Revision,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashGraphNode {
    pub id: Name,
    pub artifact: ArtifactRef,
    pub state: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashGraphEdge {
    pub id: Name,
    pub from: Name,
    pub to: Name,
    pub recipe: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashGraphRange {
    pub nodes: Vec<SquashGraphNode>,
    pub edges: Vec<SquashGraphEdge>,
    pub entries: BTreeSet<Name>,
    pub exits: BTreeSet<Name>,
    pub retained_internal_goals: BTreeSet<Name>,
    pub external_dependencies: Vec<ArtifactRef>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeafLineage {
    pub leaf: ArtifactRef,
    pub through: Vec<ArtifactRef>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RewriteRule {
    pub id: Name,
    pub version: PositiveInt,
    pub manifest: ArtifactRef,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SquashDisposition {
    Preserve,
    Replace,
    Omit,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashOperationMapping {
    pub source: OperationRef,
    pub disposition: SquashDisposition,
    pub replacement: Vec<OperationRef>,
    pub rule: Option<RewriteRule>,
    pub evidence: Vec<ArtifactRef>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObligationMappingMode {
    OriginalReceipt,
    CurrentPredicate,
    BootstrapEvidence,
    NotApplicableEmpty,
    PreserveOriginal,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashObligationMapping {
    pub source: ObligationRef,
    pub replacement: Option<ObligationRef>,
    pub mode: ObligationMappingMode,
    pub predicate: Option<SchemaBoundPayload>,
    pub evidence: Vec<ArtifactRef>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActiveEffectPolicy {
    RequireReconciliation,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashEntryCondition {
    pub structure: ArtifactRef,
    pub required_obligations: Vec<ObligationRef>,
    pub required_receipts: Vec<ArtifactRef>,
    pub predicates: Vec<SchemaBoundPayload>,
    pub active_or_unknown_effects: ActiveEffectPolicy,
    pub empty_target: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SquashRoute {
    OriginalContinue { recipes: Vec<ArtifactRef> },
    Optimized { candidate: ArtifactRef },
    Bridge { candidate: ArtifactRef },
    Bootstrap { candidate: ArtifactRef },
    RecoverFirst { original_closure: Vec<ArtifactRef> },
    Unsupported { diagnostics: Diagnostics },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashEntry {
    pub id: Name,
    pub condition: SquashEntryCondition,
    pub route: SquashRoute,
    pub obligations: Vec<SquashObligationMapping>,
    pub required_inputs: Vec<InputDecl>,
    pub profile: RuntimeProfileRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RewriteApplication {
    pub rule: RewriteRule,
    pub input: Vec<OperationRef>,
    pub output: Vec<OperationRef>,
    pub preconditions: Vec<SchemaBoundPayload>,
    pub allowed_entries: BTreeSet<Name>,
    pub preserved_contract: ArtifactRef,
    pub evidence: Vec<ArtifactRef>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreservedBoundaryKind {
    TransactionCommit,
    Lock,
    Authorization,
    Checkpoint,
    Verification,
    Cutover,
    ExternalDependency,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreservedBoundary {
    pub kind: PreservedBoundaryKind,
    pub before: Vec<OperationRef>,
    pub after: Vec<OperationRef>,
    pub contract: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreservedSegment {
    pub original: Vec<OperationRef>,
    pub reason: Name,
    pub boundaries: Vec<PreservedBoundary>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashReverseCheckpoint {
    pub entry_id: Name,
    pub state: ArtifactRef,
    pub recipe: ReverseRecipe,
    pub required_originals: Vec<ArtifactRef>,
    pub required_data: Vec<ArtifactRef>,
    pub eligibility: Vec<SchemaBoundPayload>,
    pub evidence: Vec<ArtifactRef>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SquashKind {
    MigraSquash,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashManifest {
    pub kind: SquashKind,
    pub format_version: PositiveInt,
    pub squash_id: SquashId,
    pub source_graph: ArtifactRef,
    pub source_catalog_revision: Revision,
    pub source_artifacts: Vec<ArtifactRef>,
    pub parent_squashes: Vec<ArtifactRef>,
    pub leaf_lineage: Vec<LeafLineage>,
    pub range: SquashGraphRange,
    pub operations: Vec<SquashOperationMapping>,
    pub entries: Vec<SquashEntry>,
    pub rewrites: Vec<RewriteApplication>,
    pub preserved_segments: Vec<PreservedSegment>,
    pub reverse_checkpoints: Vec<SquashReverseCheckpoint>,
    pub support_policy: ArtifactRef,
    pub compiler: PinnedComponent,
    pub profiles: Vec<RuntimeProfileRef>,
    pub schemas: Vec<SchemaRef>,
    pub retained_assets: Vec<ArtifactRef>,
    pub provenance: ArtifactRef,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashVerificationReport {
    pub manifest: ArtifactRef,
    pub entry_id: Name,
    pub fixture: ArtifactRef,
    pub runtime_closure: ArtifactRef,
    pub layers: Vec<LayerResult>,
    pub checked_contract: ArtifactRef,
    pub evidence: Vec<ArtifactRef>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SquashCatalogStatus {
    Prepared,
    Published,
    Retired,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashCatalogRecord {
    pub manifest: ArtifactRef,
    pub status: SquashCatalogStatus,
    pub support_policy: ArtifactRef,
    pub support_policy_revision: Revision,
    pub verification: Vec<ArtifactRef>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SquashCatalogTransition {
    pub expected_revision: Revision,
    pub current: SquashCatalogRecord,
    pub next: SquashCatalogStatus,
    pub evidence: Vec<ArtifactRef>,
}

pub trait SquashSemantics {
    fn validate_squash(
        &self,
        manifest: SquashManifest,
        originals: Vec<ArtifactRef>,
        proofs: Vec<ValidationProof>,
    ) -> Result<Validated<SquashManifest>, DomainViolation>;
    fn select_squash_entry(
        &self,
        manifest: &Validated<SquashManifest>,
        facts: Vec<Evidence>,
    ) -> Result<Vec<SquashEntry>, DomainViolation>;
    fn validate_squash_transition(
        &self,
        transition: SquashCatalogTransition,
    ) -> Result<Validated<SquashCatalogRecord>, DomainViolation>;
}
