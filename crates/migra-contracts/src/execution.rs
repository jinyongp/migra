//! Public, unchecked execution metadata. No handle, secret bytes, DB connection,
//! authority issuer, runtime dispatch or protocol transport is implemented here.
use crate::domain::{
    BatchStep, ChangeKnowledge, Expectation, FixedRuntimeProfileRef, LoweredOperations,
    LoweringSnapshot, Name, ObjectCoverage, Operation, PositiveInt, RecipeIr, StepPath, Timestamp,
};
use crate::foundation::ErrorDto;
use crate::storage::ExpectedRevision;
use crate::{
    ArtifactRef, BindingIdentity, BlobRef, CommandDiagnostic, Digest, OpaqueId, Revision,
    SchemaRef, UInt64Decimal,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

macro_rules! record {
    ($(#[$record_meta:meta])* $name:ident { $($(#[$field_meta:meta])* $field:ident: $ty:ty),* $(,)? } $(optional { $($optional:ident: $opt_ty:ty),* $(,)? })?) => {
        #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(deny_unknown_fields)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        $(#[$record_meta])*
        pub struct $name {
            $($(#[$field_meta])* pub $field: $ty,)*
            $($(
                #[serde(skip_serializing_if = "Option::is_none")]
                #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
                pub $optional: Option<$opt_ty>,
            )*)?
        }
    };
}
macro_rules! union {
    ($name:ident { $($variants:tt)* }) => {
        #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $name { $($variants)* }
    };
}
macro_rules! states {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(rename_all = "snake_case")]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $name { $($variant),+ }
    };
}

record!(TargetBinding {
    binding: ArtifactRef,
    binding_revision: Revision,
    identity: BindingIdentity,
    resource_name: Name,
    profile: FixedRuntimeProfileRef
});
record!(InspectionTarget { registered_target_id: OpaqueId, binding: ArtifactRef, binding_revision: Revision, profile: FixedRuntimeProfileRef } optional { expected_identity: ObservedTargetIdentity, requested_scope: ArtifactRef });
states!(AuthorityPresence {
    Present,
    Absent,
    Unknown
});
union!(ObservedTargetIdentity {
    Database { physical_target_id: OpaqueId,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        target_incarnation: Option<OpaqueId>, authority_presence: AuthorityPresence },
    Storage { authority: ArtifactRef, namespace: Name, revision: Revision },
    Resource { identity_schema: SchemaRef, identity: ArtifactRef, authority: ArtifactRef, revision: Revision },
});
record!(ObservationStamp { observed_at: Timestamp, evidence: Vec<ArtifactRef> });
union!(IdentityObservation { Observed { value: Box<ObservedTargetIdentity>, stamp: ObservationStamp }, Unknown { stamp: ObservationStamp, diagnostics: Vec<CommandDiagnostic> }, NotChecked { diagnostics: Vec<CommandDiagnostic> } });
record!(ActorScope {
    actor: OpaqueId,
    principal: OpaqueId,
    issuer: OpaqueId,
    audience: String,
    policy: ArtifactRef,
    policy_revision: Revision
});
record!(ExecutionBinding {
    target: TargetBinding,
    candidate: ArtifactRef,
    plan: ArtifactRef,
    request_id: OpaqueId,
    meaning_digest: Digest
});
record!(AttemptRef {
    run_id: OpaqueId,
    activation_id: OpaqueId,
    effect_id: OpaqueId,
    attempt_id: OpaqueId,
    session_generation: OpaqueId
});
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Coverage {
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub requested: Vec<Name>,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub checked: Vec<Name>,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub excluded: Vec<Name>,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub unsupported: Vec<Name>,
}
union!(CheckResult { Satisfied { stamp: ObservationStamp }, Unsatisfied { stamp: ObservationStamp, diagnostics: Vec<CommandDiagnostic> }, Unknown { stamp: ObservationStamp, diagnostics: Vec<CommandDiagnostic> }, NotChecked { diagnostics: Vec<CommandDiagnostic> } });
record!(Fact {
    name: Name,
    schema: SchemaRef,
    value: BlobRef,
    stamp: ObservationStamp
});
record!(ReservationRecovery {
    request_id: OpaqueId,
    meaning_digest: Digest
});
record!(RecoveryKey { target: TargetBinding, request_id: OpaqueId, meaning_digest: Digest, plan: ArtifactRef } optional { attempt: AttemptRef, reservation: ReservationRecovery });
states!(ManagementAction {
    CreateProject,
    ManageEnvironment,
    ManageTarget,
    ManageBinding,
    ManageContext,
    EditSource,
    UpdateLock,
    PublishArtifact,
    PruneStorage,
    ManageSquash,
    RequestWaiver,
    IssueWaiver,
    RevokeWaiver,
    RunScenario,
    MaterializeAdapter,
    WriteOutput
});
union!(AuthorizationAction { Read, CompileWriter, InitializeAuthority, Admit, Dispatch, Observe, Cancel, DelegateWorker, ResolveSecret, DeliverSecret, Management { operation: ManagementAction } });
union!(AuthorizationScope { ProjectInitialization { host_id: OpaqueId, source_root: OpaqueId }, Project { project_id: OpaqueId }, Connection { target: InspectionTarget }, Bootstrap { binding: Box<BootstrapBinding> }, Target { binding: TargetBinding }, Program { program: TrustedProgram }, Runner { runner: RunnerRef }, Secret { provider: ArtifactRef, purpose: SecretPurpose }, HostPackage { package: ArtifactRef, platform: Name }, TrustAuthority { authority: ArtifactRef } });
states!(RuleEffect { Permit, Deny });
record!(AuthorizationRule { effect: RuleEffect, principal: OpaqueId,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] actions: Vec<AuthorizationAction>, scope: AuthorizationScope } optional { valid_from: Timestamp, valid_until: Timestamp });
record!(AuthorizationSnapshot { actor: ActorScope, scope: AuthorizationScope,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] actions: Vec<AuthorizationAction>, rules: Vec<AuthorizationRule>, trust: CheckResult, revocation: CheckResult, revocation_revision: Revision, evaluated_at: Timestamp, source_policy: ArtifactRef, stamp: ObservationStamp });
union!(AuthorizationVerdict { Permit { scope: Box<AuthorizationScope>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] actions: Vec<AuthorizationAction> }, Deny { diagnostics: Vec<CommandDiagnostic> }, Unknown { diagnostics: Vec<CommandDiagnostic> } });
states!(Role {
    Inspect,
    Writer,
    Execute,
    Authority,
    Control,
    Bootstrap
});
record!(OperationKey {
    namespace: RegistryKey,
    name: RegistryKey,
    semantic_revision: PositiveInt
});
record!(OperationDescriptor { key: OperationKey, payload_schema: SchemaRef,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] roles: Vec<Role>, supports_atomic_group: bool, supports_batch_chunk: bool, supports_state_satisfaction: bool } optional { output_schema: SchemaRef, recovery_schema: SchemaRef });
union!(ConformanceDeclaration { NotRun, Recorded { report: ArtifactRef, scope: ArtifactRef } });
record!(CapabilityDeclaration { name: RegistryKey, declared: bool, conformance: ConformanceDeclaration } optional { constraints: SchemaRef });
record!(ProfileDescriptor { profile_id: OpaqueId, runtime_manifest: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] operations: Vec<OperationKey>, capabilities: Vec<CapabilityDeclaration>, requirements: ArtifactRef });
record!(AdapterDescriptor { adapter_id: OpaqueId, provider_id: OpaqueId, package: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] roles: Vec<Role>, operations: Vec<OperationDescriptor>, profiles: Vec<ProfileDescriptor> });
// Wire data is not a validated core capability, regardless of this type's name.
record!(ValidatedOperation {
    operation: Operation,
    operation_digest: Digest,
    descriptor: ArtifactRef,
    profile: FixedRuntimeProfileRef,
    validation_evidence: ArtifactRef
});
states!(BlockOnUnknown { Block });
union!(AtomicMember { Invoke { operation: Box<ValidatedOperation> }, Assert { probe: Box<ValidatedOperation>, expect: Box<Expectation>, coverage: Box<ObjectCoverage>, on_unknown: BlockOnUnknown } });
union!(ExecutionUnit {
    Single { operation: Box<ValidatedOperation> },
    AtomicGroup { #[cfg_attr(feature = "schema", schemars(length(min = 1)))] members: Vec<AtomicMember>, resource_name: Name },
    BatchChunk { operation: Box<ValidatedOperation>, batch_step: StepPath, stable_key: Box<BlobRef>, range_schema: Box<SchemaRef>, range: Box<BlobRef>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
        checkpoint_before: Option<Box<ArtifactRef>> },
    MetadataTransition { operation: Box<ValidatedOperation>, expected_metadata_revision: ExpectedRevision },
});
union!(UnitTemplate { Fixed { unit: ExecutionUnit, effect_id: OpaqueId }, Batch { controller: Box<BatchStep>, operations: Vec<ValidatedOperation>, effect_namespace: OpaqueId } });
record!(PlannedUnit { step: StepPath, needs: Vec<StepPath>, target: TargetBinding, template: UnitTemplate, template_digest: Digest });
record!(Precondition {
    id: Name,
    schema: SchemaRef,
    payload: BlobRef
});
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExecutionManifest {
    pub kind: ExecutionManifestKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub execution_version: u32,
    pub candidate: ArtifactRef,
    pub recipe: RecipeIr,
    pub admission_target: TargetBinding,
    pub resources: Vec<TargetBinding>,
    pub units: Vec<PlannedUnit>,
    pub preconditions: Vec<Precondition>,
    pub runtime_closure: ArtifactRef,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ExecutionManifestKind {
    #[serde(rename = "migra.execution")]
    Execution,
}
record!(ExecutionRuntimeClosure {
    kind: ExecutionRuntimeClosureKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_revision: u32,
    requirement: crate::storage::RuntimeRequirement,
    project_lock: ArtifactRef,
    schema_bundle: ArtifactRef,
    providers: Vec<ArtifactRef>
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ExecutionRuntimeClosureKind {
    #[serde(rename = "migra.runtime_closure")]
    Closure,
}
record!(PostgresPlanObservation {
    kind: PostgresPlanObservationKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_revision: u32,
    target: TargetBinding,
    management_scope: ArtifactRef,
    authority_revision: UInt64Decimal,
    policy_digest: Digest,
    observed_at: Timestamp
} optional { absent_relation: PostgresRelation, reverse_table: PostgresReverseTable, absent_column: ArtifactRef });
record!(PostgresReverseTable {
    original_run: OpaqueId,
    original_effect: OpaqueId,
    original_record: ArtifactRef,
    original_receipt: ArtifactRef,
    witness: ArtifactRef
});
record!(PostgresRelation {
    schema: String,
    name: String
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PostgresPlanObservationKind {
    #[serde(rename = "migra.postgres_plan_observation")]
    Observation,
}
record!(SqlitePlanObservation {
    kind: SqlitePlanObservationKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_revision: u32,
    target: TargetBinding,
    management_scope: ArtifactRef,
    schema_revision: UInt64Decimal,
    initialize_authority: bool,
    policy_digest: Digest,
    observed_at: Timestamp
} optional { witness: crate::sqlite::Witness });
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SqlitePlanObservationKind {
    #[serde(rename = "migra.sqlite_plan_observation")]
    Observation,
}
record!(RetainedRun {
    kind: RetainedRunKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_revision: u32,
    project_id: OpaqueId,
    request_id: OpaqueId,
    meaning_digest: Digest,
    plan_id: OpaqueId,
    plan: ArtifactRef,
    runtime: ArtifactRef,
    run_id: OpaqueId,
    attempt_id: OpaqueId,
    accepted_at: Timestamp,
    updated_at: Timestamp,
    state: RetainedRunState
} optional { effect_id: OpaqueId, previous: ArtifactRef });
union!(RetainedRunState {
    Reserved {},
    Dispatching {},
    CancelRequested {},
    Cancelled {},
    Committed { receipt: ArtifactRef },
    Rejected { error: Box<ErrorDto> },
    Unknown { diagnostics: Vec<CommandDiagnostic> },
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RetainedRunKind {
    #[serde(rename = "migra.retained_run")]
    Run,
}
record!(PlanRunReceipt {
    kind: PlanRunReceiptKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_revision: u32,
    request_id: OpaqueId,
    meaning_digest: Digest,
    plan: ArtifactRef,
    runtime: ArtifactRef,
    run_id: OpaqueId,
    attempt_id: OpaqueId
} optional { effect_id: OpaqueId, authority_revision: UInt64Decimal, authority_bootstrap: ArtifactRef, external_file: ExternalFileReceipt });
// What a committed external file left for the next plan: the ledger prefix
// including the new row, the business schema after the file, and the file.
// `approval` is present on the receipt that first approved the applied run.
record!(ExternalFileReceipt {
    source_type: Name,
    file_name: String,
    sha256: String,
    mode: Name,
    ledger_prefix: ArtifactRef,
    schema: ArtifactRef,
    allow_cascade: Vec<String>
} optional { approval: ArtifactRef });
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum PlanRunReceiptKind {
    #[serde(rename = "migra.plan_run_receipt")]
    Receipt,
}
record!(Inspection { target: InspectionTarget, actual_identity: IdentityObservation, identity: CheckResult, profile_eligibility: CheckResult, scope: CheckResult, facts: Vec<Fact>, coverage: Coverage, stamp: ObservationStamp });
union!(AuthorityLookup {
    Request { request_id: OpaqueId, meaning_digest: Digest }, Reservation { request_id: OpaqueId, meaning_digest: Digest },
    Plan { plan: ArtifactRef }, Run { run_id: OpaqueId }, Effect { run_id: OpaqueId, effect_id: OpaqueId },
    History { limit: PositiveInt,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))] cursor: Option<String> },
});
union!(AuthorityLookupTarget { Resolved { target: Box<TargetBinding> }, Bootstrap { recovery: Box<BootstrapRecoveryKey> } });
record!(AdmissionRecord {
    binding: ExecutionBinding,
    run_id: OpaqueId,
    activation_id: OpaqueId,
    admission_revision: Revision,
    receipt: ArtifactRef,
    accepted_at: Timestamp
});
union!(AuthorityItem { Admission { record: Box<AdmissionRecord> }, Bootstrap { record: Box<BootstrapRecord> }, Reservation { receipt: ArtifactRef, tickets: Vec<EffectTicket> }, Effect { attempt: AttemptRef, observation: Box<EffectObservation> }, HistoryEvent { sequence: UInt64Decimal, schema: SchemaRef, payload: BlobRef } });
union!(AuthorityRecovery { Execution { key: RecoveryKey }, Bootstrap { key: BootstrapRecoveryKey } });
states!(AbsenceScope {
    CurrentRetainedIndex
});
union!(AuthorityObservation {
    Found { revision: Revision, items: Vec<AuthorityItem>, stamp: ObservationStamp,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))] next_cursor: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))] retention_start: Option<Timestamp> },
    Absent { revision: Revision, lookup: AuthorityLookup, stamp: ObservationStamp,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))] retention_start: Option<Timestamp>, absence_scope: AbsenceScope },
    AuthorityMissing { stamp: ObservationStamp }, OutsideRetention { stamp: ObservationStamp, recovery: Box<AuthorityRecovery> },
    Indeterminate { stamp: ObservationStamp, diagnostics: Vec<CommandDiagnostic> },
});
record!(BootstrapContext { project_id: OpaqueId, scope_id: OpaqueId } optional { graph_id: OpaqueId });
record!(BootstrapBinding {
    target: InspectionTarget,
    observed_physical_target_id: OpaqueId,
    intended_incarnation: OpaqueId,
    context: BootstrapContext,
    candidate: ArtifactRef,
    plan: ArtifactRef,
    request_id: OpaqueId,
    meaning_digest: Digest
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BootstrapManifestKind {
    #[serde(rename = "migra.authority_bootstrap")]
    AuthorityBootstrap,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend(
    "if" = {"properties": {"bootstrap_version": {"const": 2}}, "required": ["bootstrap_version"]},
    "then" = {"required": ["adoption"]},
    "else" = {"not": {"required": ["adoption"]}}
)))]
pub struct AuthorityBootstrapManifest {
    pub kind: BootstrapManifestKind,
    /// Version 1 is metadata-only initialization. Version 2 additionally fixes
    /// the adoption baseline and the ledger/business-schema comparison premise.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 2)))]
    pub bootstrap_version: u32,
    pub authority_namespace: Name,
    pub authority_format: SchemaRef,
    pub intended_incarnation: OpaqueId,
    pub context: BootstrapContext,
    pub management_scope: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(extend("const" = true)))]
    pub metadata_only: bool,
    /// Present exactly when `bootstrap_version` is 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))]
    pub adoption: Option<AdoptionPremise>,
}
// Comparison premise for one adoption transaction. `schema` is the observed
// business-schema snapshot and every ledger is excluded from it.
record!(AdoptionPremise {
    evidence: ArtifactRef,
    schema: ArtifactRef,
    ledgers: Vec<ExternalLedgerRef>
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AdoptionEvidenceKind {
    #[serde(rename = "migra.adoption_evidence")]
    Evidence,
}
// Fixed baseline of one existing target. `authority_absence` is the target
// observation proving absent Migra authority; it is also the bootstrap
// candidate, while this evidence itself is never a candidate.
record!(AdoptionEvidence {
    kind: AdoptionEvidenceKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_revision: u32,
    target: InspectionTarget,
    physical_target_id: OpaqueId,
    intended_incarnation: OpaqueId,
    context: BootstrapContext,
    profile: FixedRuntimeProfileRef,
    policy_digest: Digest,
    authority_absence: ArtifactRef,
    schema: ArtifactRef,
    management_scope: ArtifactRef,
    observed_at: Timestamp
} optional { external_history_ref: ArtifactRef, wrangler_binding_ref: ArtifactRef });
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ExternalHistoryEvidenceKind {
    #[serde(rename = "migra.external_history_evidence")]
    Evidence,
}
// External history fixed to the same target and scope as its adoption
// evidence. Source IDs are unique; live and file provenance never mix.
record!(ExternalHistoryEvidence {
    kind: ExternalHistoryEvidenceKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_revision: u32,
    physical_target_id: OpaqueId,
    context: BootstrapContext,
    management_scope: ArtifactRef,
    sources: Vec<ExternalHistorySource>
} optional {
    // Digest of the operator's external history policy file that admitted
    // live ledgers outside the registered schemas; apply compares it again.
    history_policy_digest: Digest
});
states!(ExternalHistoryProvenance {
    OperatorManifest,
    LiveLedger
});
record!(ExternalHistorySource {
    source_id: Name,
    source_type: Name,
    source_format_revision: PositiveInt,
    // Revision of the reader output in `normalized`; later plans compare it.
    normalization_revision: PositiveInt,
    provenance: ExternalHistoryProvenance,
    // First page of the normalized history; `normalized_pages` continues it
    // in order so every page stays inside the artifact limits.
    normalized: ArtifactRef
} optional {
    ledger: ExternalLedgerRef,
    normalized_pages: Vec<ArtifactRef>,
    // Whether a reader matched the entries against file bytes; absent when
    // no file comparison ran.
    checksum_matched: bool
});
// Adapter definition and raw-row observations of one ledger, kept apart from
// the reader's normalized result. `row_pages` continues `rows` in order.
record!(ExternalLedgerRef {
    location: LedgerLocation,
    definition: ArtifactRef,
    rows: ArtifactRef
} optional {
    row_pages: Vec<ArtifactRef>
});
record!(LedgerLocation { table: String } optional { schema: String });
record!(BootstrapRecord {
    binding: BootstrapBinding,
    physical_target_id: OpaqueId,
    target_incarnation: OpaqueId,
    run_id: OpaqueId,
    creation_receipt: ArtifactRef,
    authority_revision: Revision,
    created_at: Timestamp
});
record!(BootstrapRecoveryKey {
    target: InspectionTarget,
    physical_target_id: OpaqueId,
    intended_incarnation: OpaqueId,
    request_id: OpaqueId,
    meaning_digest: Digest,
    plan: ArtifactRef
});
union!(BootstrapReport {
    Confirmed { record: BootstrapRecord, creation_receipt: ArtifactRef, authority_revision: Revision, stamp: ObservationStamp },
    Existing { record: BootstrapRecord, creation_receipt: ArtifactRef, stamp: ObservationStamp,
        #[cfg_attr(feature = "schema", schemars(extend("const" = true)))] replayed: bool },
    Rejected { error: ErrorDto }, Unknown { recovery: BootstrapRecoveryKey, evidence: Vec<ArtifactRef> },
});
record!(ValidationEntry {
    id: Name,
    result: CheckResult
});
union!(GuardState { Held { session_generation: OpaqueId, evidence: Vec<ArtifactRef> }, Lost { evidence: Vec<ArtifactRef> }, Unknown { evidence: Vec<ArtifactRef> } });
record!(ValidationReport { authority_revision: Revision, entries: Vec<ValidationEntry>, identity: CheckResult, authorization: CheckResult, profile: CheckResult, guard: GuardState, stamp: ObservationStamp });
union!(AdmissionMode { New, Resume { run_id: OpaqueId, activation_id: OpaqueId, recovery: ArtifactRef, expected_run_revision: Revision }, ReserveEffects { run_id: OpaqueId, activation_id: OpaqueId, expected_run_revision: Revision, reservation_request_id: OpaqueId, reservation_meaning_digest: Digest } });
union!(EffectIdentity { Fixed { effect_id: OpaqueId }, Batch { namespace: OpaqueId, body_step: StepPath, stable_key: BlobRef, source_version: BlobRef } });
record!(EffectIntent {
    qualified_step: StepPath,
    target: TargetBinding,
    identity: EffectIdentity,
    unit_digest: Digest,
    attempt_id: OpaqueId,
    session_generation: OpaqueId,
    expected_effect_revision: ExpectedRevision
});
states!(AdmissionChange {
    RunCreated,
    RunResumed,
    EffectsReserved
});
record!(EffectTicket {
    admission: AdmissionRecord,
    target: TargetBinding,
    attempt: AttemptRef,
    qualified_step: StepPath,
    unit_digest: Digest,
    expected_effect_revision: ExpectedRevision,
    authority_proof: ArtifactRef
});
union!(AdmissionOutcome {
    New { change: AdmissionChange, record: AdmissionRecord, tickets: Vec<EffectTicket>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))] reservation_receipt: Option<ArtifactRef>, authority_revision: Revision },
    Existing { change: AdmissionChange, record: AdmissionRecord, tickets: Vec<EffectTicket>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))] reservation_receipt: Option<ArtifactRef>, authority_revision: Revision,
        #[cfg_attr(feature = "schema", schemars(extend("const" = true)))] replayed: bool, stamp: ObservationStamp },
    Rejected { error: ErrorDto }, Unknown { recovery: RecoveryKey, evidence: Vec<ArtifactRef> },
});
states!(DispatchStage {
    NotDispatched,
    Dispatched,
    Unknown
});
union!(OutputState { Available { schema: SchemaRef, value: BlobRef, receipt: ArtifactRef }, NotRequired, Unavailable { diagnostics: Vec<CommandDiagnostic> }, Unknown { evidence: Vec<ArtifactRef> } });
union!(EffectOutcome { NotStarted { evidence: Vec<ArtifactRef> }, Running {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))] job: Option<ArtifactRef> },
    Committed { receipt: ArtifactRef }, RolledBack { receipt: ArtifactRef }, Failed { receipt: ArtifactRef, diagnostics: Vec<CommandDiagnostic> }, StateSatisfied { evidence: ArtifactRef }, Unknown { evidence: Vec<ArtifactRef> },
});
states!(Continuation {
    ObserveOriginal,
    RecoverOutput,
    ExplicitResume,
    StopConfirmed,
    NoFurtherDispatch
});
record!(
    #[cfg_attr(feature = "schema", schemars(extend("allOf" = [
        {
            "if": {"properties":{"stage":{"const":"not_dispatched"}}, "required":["stage"]},
            "then": {"properties":{
                "effect":{"properties":{"kind":{"const":"not_started"}, "evidence":{"minItems":1}}, "required":["kind","evidence"]},
                "output":{"properties":{"kind":{"const":"not_required"}}, "required":["kind"]},
                "changes":{"const":"none"}, "diagnostics":{"minItems":1}
            }}
        },
        {
            "if": {"properties":{"stage":{"const":"unknown"}}, "required":["stage"]},
            "then": {"properties":{"effect":{"properties":{"kind":{"const":"unknown"}}, "required":["kind"]}}}
        },
        {
            "if": {"properties":{
                "effect":{"properties":{"kind":{"const":"committed"}}, "required":["kind"]},
                "output":{"properties":{"kind":{"const":"unavailable"}}, "required":["kind"]}
            }, "required":["effect","output"]},
            "then": {"properties":{"continuation":{"enum":["recover_output","no_further_dispatch"]}}}
        }
    ])))]
    DispatchReport { attempt: AttemptRef, unit_digest: Digest, stage: DispatchStage, effect: EffectOutcome, changes: ChangeKnowledge, output: OutputState, guard: GuardState, continuation: Continuation, stamp: ObservationStamp, diagnostics: Vec<CommandDiagnostic>, recovery: RecoveryKey } optional { authority_revision: Revision, effect_revision: Revision });
states!(SessionState {
    Open,
    Poisoned,
    Lost,
    Closing,
    Closed
});
states!(SessionClosure {
    ConfirmedClosed,
    Unknown
});
states!(GuardRelease {
    ConfirmedReleased,
    Unknown
});
record!(CloseReport { session_generation: OpaqueId, session: SessionClosure, guard_release: GuardRelease, stamp: ObservationStamp, diagnostics: Vec<CommandDiagnostic> });
record!(EffectObservation { attempt: AttemptRef, effect: EffectOutcome, changes: ChangeKnowledge, output: OutputState, guard: GuardState, coverage: Coverage, stamp: ObservationStamp, diagnostics: Vec<CommandDiagnostic> } optional { authority_revision: Revision, effect_revision: Revision });
states!(CancelDelivery {
    NotSent,
    Attempted,
    Acknowledged
});
states!(SubsequentDispatch { Blocked, Unknown });
union!(CancelOutcome { Recorded { request_id: OpaqueId, revision: Revision, receipt: ArtifactRef, delivery: CancelDelivery, subsequent_dispatch: SubsequentDispatch, stamp: ObservationStamp }, AlreadyRecorded { request_id: OpaqueId, receipt: ArtifactRef, revision: Revision, stamp: ObservationStamp }, Rejected { error: ErrorDto }, Unknown { recovery: Box<RecoveryKey>, evidence: Vec<ArtifactRef> } });
record!(TrustedProgram { executable: ArtifactRef, runtime: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(inner(regex(pattern = r"^[^\x00]*$"))))] arguments: Vec<String>, cwd_snapshot: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] environment_names: Vec<EnvironmentVariableName>,
    #[cfg_attr(feature = "schema", schemars(extend("propertyNames" = {"type":"string", "minLength":1, "pattern":r"^[^\x00=]+$"})))] public_environment: BTreeMap<EnvironmentVariableName, PublicEnvironmentValue>, policy: ArtifactRef });
record!(StdioAdapterPackage {
    kind: StdioAdapterPackageKind,
    version: crate::release::ExactVersion,
    program: TrustedProgram,
    binary: BlobRef
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StdioAdapterPackageKind {
    #[serde(rename = "migra.stdio_adapter_package")]
    Package,
}
record!(WriterResult { compile_attempt: OpaqueId, output: LoweredOperations, output_receipt: ArtifactRef, attempt_revision: Revision, observations: Vec<ArtifactRef> });
union!(WriterReport { Complete { result: Box<WriterResult> }, Running { compile_attempt: OpaqueId, locator: ArtifactRef, revision: Revision }, Rejected { error: ErrorDto }, Failed { compile_attempt: OpaqueId, receipt: ArtifactRef, diagnostics: Vec<CommandDiagnostic>, revision: Revision }, Unknown { compile_attempt: OpaqueId, evidence: Vec<ArtifactRef>, expected_attempt_revision: ExpectedRevision } });
union!(WriterStopOutcome { ConfirmedStopped { receipt: ArtifactRef, revision: Revision }, Requested { receipt: ArtifactRef, revision: Revision }, Rejected { error: ErrorDto }, Unknown { compile_attempt: OpaqueId, evidence: Vec<ArtifactRef> } });
record!(RunnerCapability {
    survive_client_exit: bool,
    survive_logout: bool,
    restart_after_host_failure: bool,
    observe_process_exit: bool,
    stop_process_group: bool,
    fence_stale_dispatch: bool,
    receipt_retention: bool,
    credential_resolution: bool
});
record!(RunnerRef {
    runner_id: OpaqueId,
    registration: ArtifactRef,
    runtime: ArtifactRef
});
record!(RunnerInspection {
    runner: RunnerRef,
    capabilities: RunnerCapability,
    eligible: CheckResult,
    stamp: ObservationStamp
});
record!(ExecutionPins { closure_manifest: ArtifactRef, runtime_pin_receipt: ArtifactRef, artifact_pin_receipt: ArtifactRef, provider_lifetime_evidence: Vec<ArtifactRef> });
record!(RunnerAcceptance {
    runner: RunnerRef,
    admission: AdmissionRecord,
    job_locator: ArtifactRef,
    receipt: ArtifactRef,
    request_revision: Revision,
    stamp: ObservationStamp
});
union!(RunnerOutcome { Accepted { acceptance: RunnerAcceptance }, Existing { acceptance: RunnerAcceptance, #[cfg_attr(feature = "schema", schemars(extend("const" = true)))] replayed: bool }, Rejected { error: ErrorDto }, Unknown { recovery: RecoveryKey, evidence: Vec<ArtifactRef> } });
states!(RunnerProcessState {
    NotStarted,
    Running,
    Exited,
    Unknown
});
record!(RunnerObservation { process: RunnerProcessState, stamp: ObservationStamp } optional { acceptance: RunnerAcceptance, run_observation: ArtifactRef });
union!(ExecutionOwner { Foreground, Registered { runner: RunnerRef, detach: bool } });
states!(RunExecutionState {
    NotStarted,
    Running,
    Partial,
    Complete,
    Failed,
    Unknown
});
record!(ExecutionResult { state: RunExecutionState, changes: ChangeKnowledge, condition: CheckResult, output: OutputState, diagnostics: Vec<CommandDiagnostic>, replayed: bool } optional { admission: AdmissionRecord, observation: ArtifactRef });
union!(ExecutionOutcome { Returned { result: ExecutionResult }, Accepted { acceptance: RunnerAcceptance }, Rejected { error: ErrorDto }, Unknown { recovery: RecoveryKey, evidence: Vec<ArtifactRef> } });
union!(WaitOutcome { Completed { result: ExecutionResult }, TerminalFailure { result: ExecutionResult }, Unknown { result: ExecutionResult }, DeadlineReached { result: ExecutionResult } });
union!(CredentialTarget { Unresolved { target: InspectionTarget }, Resolved { target: TargetBinding } });
union!(SecretPurpose {
    Semantic { slot: Name, provider_version: SemanticProviderVersion,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "schema", schemars(extend("not" = {"type": "null"})))] protected_snapshot: Option<ArtifactRef> },
    Authentication { issuer: OpaqueId, principal: OpaqueId, audience: String, target: Box<CredentialTarget>, allowed_actions: Vec<Name>, renewable: bool },
});
record!(SecretMetadata { provider: ArtifactRef, purpose: SecretPurpose, recoverable: bool, delegable: bool, evidence: Vec<ArtifactRef> } optional { expires_at: Timestamp });
union!(SecretDelivery { RestrictedDescriptor { slot: Name }, PrivateFile { slot: Name }, NamedEnvironment { name: EnvironmentVariableName } });
record!(SecretDeliveryReceipt { recipient: ArtifactRef, channel: SecretDelivery, metadata: SecretMetadata, evidence: Vec<ArtifactRef> });
states!(BuiltinSecretRole {
    Authentication,
    SemanticPayload
});
record!(BuiltinSecretRecipient {
    component: ArtifactRef,
    profile: FixedRuntimeProfileRef,
    role: BuiltinSecretRole
});
record!(SecretUseReceipt { recipient: BuiltinSecretRecipient, metadata: SecretMetadata, evidence: Vec<ArtifactRef> });
union!(AdapterPackageSource { LockedClosure { lock: ArtifactRef, package: ArtifactRef, descriptor: ArtifactRef }, FixedBundle { bundle: BlobRef, manifest: ArtifactRef, package: ArtifactRef, descriptor: ArtifactRef } });
record!(AdapterMaterialization {
    adapter_id: OpaqueId,
    package: ArtifactRef,
    descriptor: ArtifactRef,
    platform: Name,
    installation_id: OpaqueId,
    revision: Revision,
    content_manifest: ArtifactRef,
    runtime_pin_receipt: ArtifactRef,
    receipt: ArtifactRef,
    stamp: ObservationStamp
});
union!(AdapterMaterializationOutcome { Materialized { value: AdapterMaterialization }, Existing { value: AdapterMaterialization, #[cfg_attr(feature = "schema", schemars(extend("const" = true)))] replayed: bool }, Missing { required: Vec<ArtifactRef>, diagnostics: Vec<CommandDiagnostic> }, Rejected { error: ErrorDto }, Unknown { request_id: OpaqueId, meaning_digest: Digest, destination_profile: ArtifactRef, evidence: Vec<ArtifactRef> } });

// Named-object JSON-RPC params. These contain no CallContext, AuthHandle,
// IdentityHandle, SecretLease, raw argv authority token or operating-system handle.
record!(InitializeParams {
    protocol_major: ProtocolMajor,
    protocol_minor: ProtocolMinor,
    role: Role,
    descriptor: ArtifactRef,
    profile: FixedRuntimeProfileRef,
    request_context: OpaqueId
});
record!(InitializeResult { protocol_major: ProtocolMajor, protocol_minor: ProtocolMinor, descriptor: ArtifactRef, profile: FixedRuntimeProfileRef, supported_operations: Vec<OperationKey>, evidence: Vec<ArtifactRef> });
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProtocolMajor(
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))] pub u32,
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProtocolMinor(
    #[cfg_attr(
        feature = "schema",
        schemars(range(min = 0, max = 9007199254740991_u64))
    )]
    pub u64,
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RegistryKey(
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[a-z][a-z0-9_.-]*$")))] pub String,
);
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EnvironmentVariableName(
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[^\x00=]+$")))] pub String,
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PublicEnvironmentValue(
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[^\x00]*$")))] pub String,
);
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SemanticProviderVersion(
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^(?!latest$)[^\x00-\x1F\x7F-\x9F]+$"))
    )]
    pub String,
);
record!(CompileParams {
    compile_attempt: OpaqueId,
    meaning_digest: Digest,
    input: LoweringSnapshot,
    staging_manifest: ArtifactRef
});
record!(CompileResult {
    result: WriterReport
});
record!(InspectParams {
    target: InspectionTarget,
    endpoint: crate::documents::ConnectionEndpoint,
    selector: crate::documents::SourceSelector,
    requested_facts: Vec<Name>,
    include_scope: bool
});
record!(InspectResult {
    inspection: Inspection
});
record!(InvokeParams {
    ticket: EffectTicket,
    unit: ExecutionUnit,
    expected_authority_revision: Revision
});
record!(InvokeResult {
    report: DispatchReport
});
record!(ObserveParams { attempt: AttemptRef, expected_authority_revision: Revision, requested: Vec<Name> } optional { receipt: ArtifactRef, job: ArtifactRef });
record!(ObserveResult {
    observation: EffectObservation
});
record!(CancelParams {
    attempt: AttemptRef,
    request_id: OpaqueId,
    meaning_digest: Digest,
    expected_authority_revision: Revision,
    expected_effect_revision: Revision
});
record!(CancelResult {
    outcome: CancelOutcome
});

/// Inventory of the existing v1 methods; unsupported guard/admission mapping is
/// absent. Presence of `invoke` metadata is not a guarded execution capability.
pub const STDIO_METHODS: [&str; 6] = [
    "migra.initialize",
    "migra.compile",
    "migra.inspect",
    "migra.invoke",
    "migra.observe",
    "migra.cancel",
];
pub const STDIO_PROTOCOL_MAJOR: u32 = 1;
pub const STDIO_INSPECT_MINOR: u64 = 1;
pub const STDIO_MAX_FRAME_BYTES: u32 = 1_048_576;
pub const STDIO_MAX_JSON_DEPTH: u32 = 64;
pub const STDIO_GUARDED_EXECUTION_SUPPORTED: bool = false;
pub mod stdio;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum JsonRpcVersion {
    #[serde(rename = "2.0")]
    V2,
}

macro_rules! rpc_request {
    ($record:ident, $method:ident, $wire_name:literal, $params:ty) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $method {
            #[serde(rename = $wire_name)]
            Method,
        }
        record!($record {
            jsonrpc: JsonRpcVersion,
            id: OpaqueId,
            method: $method,
            params: $params
        });
    };
}
rpc_request!(
    InitializeRpcRequest,
    InitializeMethod,
    "migra.initialize",
    InitializeParams
);
rpc_request!(
    CompileRpcRequest,
    CompileMethod,
    "migra.compile",
    CompileParams
);
rpc_request!(InvokeRpcRequest, InvokeMethod, "migra.invoke", InvokeParams);
rpc_request!(
    InspectRpcRequest,
    InspectMethod,
    "migra.inspect",
    InspectParams
);
rpc_request!(
    ObserveRpcRequest,
    ObserveMethod,
    "migra.observe",
    ObserveParams
);
rpc_request!(CancelRpcRequest, CancelMethod, "migra.cancel", CancelParams);

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AdapterRpcRequest {
    Initialize(Box<InitializeRpcRequest>),
    Compile(Box<CompileRpcRequest>),
    Inspect(Box<InspectRpcRequest>),
    Invoke(Box<InvokeRpcRequest>),
    Observe(Box<ObserveRpcRequest>),
    Cancel(Box<CancelRpcRequest>),
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AdapterRpcSuccess<R> {
    pub jsonrpc: JsonRpcVersion,
    pub id: OpaqueId,
    pub result: R,
}
record!(AdapterRpcErrorBody { code: i32, message: String } optional { data: ErrorDto });
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AdapterRpcError {
    pub jsonrpc: JsonRpcVersion,
    pub id: crate::Nullable<OpaqueId>,
    pub error: AdapterRpcErrorBody,
}

/// Declaration of byte-framing obligations, not an input reader implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StdioFramingPolicy {
    pub utf8_only: bool,
    pub output_lf: bool,
    pub accept_input_crlf: bool,
    pub reject_bom: bool,
    pub reject_blank_lines: bool,
    pub reject_duplicate_keys: bool,
    pub reject_batch: bool,
    pub reject_raw_stdout_logs: bool,
    pub named_object_params_only: bool,
    pub string_request_id_only: bool,
    pub max_frame_bytes: u32,
    pub max_json_depth: u32,
    pub length_measure: FrameLengthMeasure,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameLengthMeasure {
    Utf8PayloadExcludingLineTerminator,
}
pub const STDIO_FRAMING_POLICY: StdioFramingPolicy = StdioFramingPolicy {
    utf8_only: true,
    output_lf: true,
    accept_input_crlf: true,
    reject_bom: true,
    reject_blank_lines: true,
    reject_duplicate_keys: true,
    reject_batch: true,
    reject_raw_stdout_logs: true,
    named_object_params_only: true,
    string_request_id_only: true,
    max_frame_bytes: STDIO_MAX_FRAME_BYTES,
    max_json_depth: STDIO_MAX_JSON_DEPTH,
    length_measure: FrameLengthMeasure::Utf8PayloadExcludingLineTerminator,
};
