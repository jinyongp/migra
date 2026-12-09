//! Durable storage carriers. No backend, filesystem, GC, or transaction evaluator.
use crate::{
    ArtifactRef, BlobRef, CommandDiagnostic, Digest, HistoryKey, OpaqueId, Revision, SchemaRef,
    UInt64Decimal,
};
use serde::{Deserialize, Serialize};

macro_rules! record {
    (@fields $name:ident [$($fields:tt)*]) => {
        #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(deny_unknown_fields)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub struct $name { $($fields)* }
    };
    (@fields $name:ident [$($fields:tt)*] , $($rest:tt)*) => { record!(@fields $name [$($fields)*] $($rest)*); };
    (@fields $name:ident [$($fields:tt)*] $(#[$meta:meta])* $field:ident: Option<$ty:ty>, $($rest:tt)*) => {
        record!(@fields $name [$($fields)* $(#[$meta])* #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))] pub $field: Option<$ty>,] $($rest)*);
    };
    (@fields $name:ident [$($fields:tt)*] $(#[$meta:meta])* $field:ident: $ty:ty, $($rest:tt)*) => {
        record!(@fields $name [$($fields)* $(#[$meta])* pub $field: $ty,] $($rest)*);
    };
    ($name:ident { $($fields:tt)* }) => { record!(@fields $name [] $($fields)* ,); };
}
macro_rules! union {
    ($name:ident { $($variant:ident { $($(#[$meta:meta])* $field:ident : $ty:ty),* $(,)? }),* $(,)? }) => {
        #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $name { $($variant { $($(#[$meta])* $field: $ty),* }),* }
    };
}
macro_rules! label {
    ($name:ident { $($variant:ident),* $(,)? }) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
        #[serde(rename_all = "snake_case")]
        #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
        pub enum $name { $($variant),* }
    };
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ExpectedRevision {
    Absent {},
    Exact { revision: Revision },
}
record!(RuntimeRequirement {
    release_manifest: ArtifactRef,
    executable_digest: Digest,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    native_target: String
});
record!(StoredClosure { root: ArtifactRef, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] artifacts: Vec<ArtifactRef>, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] blobs: Vec<BlobRef>, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] runtimes: Vec<RuntimeRequirement>, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] protected_dependencies: Vec<ArtifactRef>, digest: Digest });
record!(RuntimeSubject {
    installation_id: OpaqueId,
    requirement: RuntimeRequirement
});
union!(ResourceSubject {
    Artifact { artifact: ArtifactRef }, Blob { blob: BlobRef }, Runtime { runtime: RuntimeSubject },
    RuntimeBytes { requirement: RuntimeRequirement }, Closure { root: ArtifactRef, closure_digest: Digest }
});
union!(PinOwner {
    ProjectLock { project_id: OpaqueId, worktree_id: OpaqueId, lock_digest: Digest }, Run { run_id: OpaqueId },
    Worker { worker_id: OpaqueId, generation: Revision }, Support { entry_id: OpaqueId }, Recovery { run_id: OpaqueId },
    Selection { selection_name: OpaqueId }, UserHold { hold_id: OpaqueId }, Publication { operation_id: OpaqueId },
    Draft { draft_id: OpaqueId }, CompileAttempt { attempt_id: OpaqueId }
});
union!(PinState { Pending { operation_id: OpaqueId }, Active { #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] binding_evidence: Vec<ArtifactRef> }, Held { #[cfg_attr(feature = "schema", schemars(length(min = 1)))] reason_code: String, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> }, Released { #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] release_evidence: Vec<ArtifactRef> } });
record!(PinRecord { id: OpaqueId, subject: ResourceSubject, owner: PinOwner, state: PinState, revision: Revision, transition_operation_id: OpaqueId, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence_refs: Vec<ArtifactRef> });

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SourcePath {
    #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("items" = {"type":"string", "minLength":1, "pattern":r"^[^/\\\u0000]+$", "not":{"enum":[".",".."]}})))]
    pub segments: Vec<String>,
}
label!(SourceRole {
    ProjectConfig,
    Lock,
    Change,
    Fragment,
    Scenario,
    Values,
    Targets,
    NativeAsset,
    HistoryManifest,
    HistoryTableMap,
    HistoryFile
});
impl SourceRole {
    pub fn digest_domain(self) -> &'static str {
        match self {
            Self::ProjectConfig => "migra/source/project_config/1/raw",
            Self::Lock => "migra/source/lock/1/raw",
            Self::Change => "migra/source/change/1/raw",
            Self::Fragment => "migra/source/fragment/1/raw",
            Self::Scenario => "migra/source/scenario/1/raw",
            Self::Values => "migra/source/values/1/raw",
            Self::Targets => "migra/source/targets/1/raw",
            Self::NativeAsset => "migra/source/native_asset/1/raw",
            Self::HistoryManifest => "migra/source/history_manifest/1/raw",
            Self::HistoryTableMap => "migra/source/history_table_map/1/raw",
            Self::HistoryFile => "migra/source/history_file/1/raw",
        }
    }
}
record!(SourceEntryRequest { path: SourcePath, role: SourceRole, #[serde(skip_serializing_if = "Option::is_none")] expected_digest: Option<Digest>, max_bytes: UInt64Decimal });
record!(SourceEntry {
    path: SourcePath,
    role: SourceRole,
    blob: BlobRef,
    source_revision: Revision
});
union!(SnapshotConsistency { VerifiedPerFile {}, NativeSnapshot { profile: OpaqueId, evidence: ArtifactRef } });
record!(CapturedSourceSnapshot { manifest: ArtifactRef, entries: Vec<SourceEntry>, closure_digest: Digest, consistency: SnapshotConsistency, source_root: OpaqueId, #[serde(skip_serializing_if = "Option::is_none")] publication_pin: Option<PinRecord> });
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SourceSnapshotManifestKind {
    #[serde(rename = "migra.source_snapshot")]
    SourceSnapshot,
}
// Exact persisted bytes exclude their own ArtifactRef. The returned
// CapturedSourceSnapshot is a reference carrier, not a self-hashed manifest.
record!(SourceSnapshotManifest {
    kind: SourceSnapshotManifestKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    entries: Vec<SourceEntry>,
    closure_digest: Digest,
    consistency: SnapshotConsistency,
    source_root: OpaqueId
});
record!(SourceFileWrite {
    path: SourcePath,
    content: BlobRef,
    expected: ExpectedRevision
});
record!(SourceViewCondition {
    project_id: OpaqueId,
    key: ProjectRecordKey,
    expected: ExpectedRevision
});
union!(SourceFileWriteOutcome {
    Written { source_revision: Revision, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> }, Unchanged { source_revision: Revision, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> },
    Rejected { error: crate::foundation::PortErrorDto }, Unknown { #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> }, NotAttempted {}
});
record!(SourceWriteItem {
    path: SourcePath,
    content: BlobRef,
    outcome: SourceFileWriteOutcome
});
record!(SourceWriteReport { operation_id: OpaqueId, items: Vec<SourceWriteItem>, #[serde(skip_serializing_if = "Option::is_none")] observed_view_revision: Option<Revision> });
record!(ExplicitOutputReport { path: SourcePath, content: BlobRef, publication_revision: Revision, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> });
record!(ReadRange {
    offset: UInt64Decimal,
    max_bytes: UInt64Decimal
});
record!(ReadChunk {
    offset: UInt64Decimal,
    bytes: crate::foundation::ByteString,
    end: bool
});
record!(UploadChunk {
    offset: UInt64Decimal,
    bytes: crate::foundation::ByteString
});
record!(UploadProgress {
    accepted_length: UInt64Decimal
});
record!(BlobPublish {
    blob: BlobRef,
    publication_revision: Revision,
    durability: DurableCommitEvidence,
    // Retention metadata is not serialized authority. Consumers establish their
    // own pin before explicitly ending this original publication obligation.
    #[serde(skip_serializing_if = "Option::is_none")]
    publication_pin: Option<PinRecord>
});
union!(StagingDisposition { Removed {}, Retained { operation_id: OpaqueId, reason_code: String } });
record!(ArtifactPublication {
    artifact: ArtifactRef,
    catalog_revision: Revision,
    closure: StoredClosure,
    #[serde(skip_serializing_if = "Option::is_none")]
    publication_pin: Option<PinRecord>
});
union!(DurableCommitEvidence { Confirmed { profile: OpaqueId, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence_refs: Vec<ArtifactRef> }, Unknown { stage: PublicationStage, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence_refs: Vec<ArtifactRef> } });
label!(PublicationStage {
    Staging,
    FileSynced,
    NamePublished,
    DirectorySynced,
    CatalogCommitted
});

union!(ProjectRecordKey {
    Draft { id: OpaqueId }, Context { id: OpaqueId }, CompileAttempt { id: OpaqueId }, RequestReceipt { id: OpaqueId },
    ArtifactIndex { artifact: ArtifactRef }, ArtifactNamedRef { name: String }, Projection { history: HistoryKey },
    Environment { id: OpaqueId }, Target { id: OpaqueId }, EnvironmentName { name: String }, TargetName { name: String },
    BindingName { environment_id: OpaqueId, resource: String }, ContextForWorktree { worktree_id: OpaqueId },
    Binding { id: OpaqueId }, Scope { id: OpaqueId }, Graph { id: OpaqueId }, SupportEntry { id: OpaqueId }, Waiver { id: OpaqueId }, Squash { id: OpaqueId }
});
record!(ProjectRecord { key: ProjectRecordKey, schema: SchemaRef, payload: ArtifactRef, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] references: Vec<ResourceSubject>, revision: Revision });
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum NamedArtifactRefKind {
    #[serde(rename = "migra.artifact_ref")]
    ArtifactRef,
}
record!(NamedArtifactRefRecord {
    kind: NamedArtifactRefKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    name: String,
    artifact: ArtifactRef
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ArtifactIndexKind {
    #[serde(rename = "migra.artifact_index")]
    ArtifactIndex,
}
record!(ArtifactIndexRecord {
    kind: ArtifactIndexKind,
    format_revision: crate::cli::FormatRevisionOne,
    artifact: ArtifactRef,
    origin: crate::cli::ArtifactOrigin,
    created_at: crate::domain::Timestamp,
    project_pin: OpaqueId,
});
union!(UniqueIndexState { Bound {}, Released { operation_id: OpaqueId } });
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EnvironmentNameKind {
    #[serde(rename = "migra.environment_name")]
    EnvironmentName,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TargetNameKind {
    #[serde(rename = "migra.target_name")]
    TargetName,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BindingNameKind {
    #[serde(rename = "migra.binding_name")]
    BindingName,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WorktreeContextKind {
    #[serde(rename = "migra.worktree_context")]
    WorktreeContext,
}
record!(EnvironmentNameIndexRecord {
    kind: EnvironmentNameKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    name: String,
    environment_id: OpaqueId,
    state: UniqueIndexState
});
record!(TargetNameIndexRecord {
    kind: TargetNameKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    name: String,
    target_id: OpaqueId,
    state: UniqueIndexState
});
record!(BindingNameIndexRecord {
    kind: BindingNameKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    environment_id: OpaqueId,
    resource: String,
    binding_id: OpaqueId,
    state: UniqueIndexState
});
record!(ContextForWorktreeIndexRecord {
    kind: WorktreeContextKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    worktree_id: OpaqueId,
    context_id: OpaqueId,
    state: UniqueIndexState
});
record!(ProjectReadCondition {
    key: ProjectRecordKey,
    expected: ExpectedRevision
});
record!(ProjectBatchResult { records: Vec<ProjectRecord>, revision: Revision });
union!(ProjectUniqueSelector { EnvironmentName { name: String }, TargetName { name: String }, BindingName { environment_id: OpaqueId, resource: String }, ContextForWorktree { worktree_id: OpaqueId } });
union!(ProjectNameLookup { Absent { generation: Revision }, Available { index: ProjectRecord, generation: Revision }, Bound { index: ProjectRecord, record: Box<ProjectRecord>, generation: Revision } });
label!(ProjectRecordNamespace {
    Draft,
    Context,
    CompileAttempt,
    ArtifactIndex,
    ArtifactNamedRef,
    Projection,
    RequestReceipt,
    Environment,
    Target,
    Binding,
    Scope,
    Graph,
    EnvironmentName,
    TargetName,
    BindingName,
    ContextForWorktree,
    SupportEntry,
    Waiver,
    Squash
});
record!(ProjectRecordFilter { namespace: ProjectRecordNamespace, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] ids: Vec<String>, #[serde(skip_serializing_if = "Option::is_none")] kind: Option<String> });
record!(ProjectRecordPage { items: Vec<ProjectRecord>, generation: Revision, #[serde(skip_serializing_if = "Option::is_none")] next_cursor: Option<OpaqueId>, coverage: ArtifactRef });

record!(ArchiveProfileRef {
    id: OpaqueId,
    revision: Revision,
    descriptor: ArtifactRef
});
union!(ArchiveSubject { Artifact { artifact: ArtifactRef }, Blob { blob: BlobRef }, RuntimeBytes { requirement: RuntimeRequirement }, Closure { root: ArtifactRef, closure_digest: Digest } });
record!(ArchiveObject {
    subject: ArchiveSubject,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    object_key: String,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    object_version: String,
    checksum: Digest,
    byte_length: UInt64Decimal
});
record!(ArchiveReceipt { id: OpaqueId, profile: ArchiveProfileRef, closure: StoredClosure, objects: Vec<ArchiveObject>, manifest: ArtifactRef, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] protection_evidence: Vec<ArtifactRef>, revision: Revision });
record!(ArchiveFetched { subject: ArchiveSubject, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] local_refs: Vec<ArtifactRef>, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] local_blobs: Vec<BlobRef> });
union!(ArchiveVerification { Complete { receipt: Box<ArchiveReceipt>, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> }, Incomplete { #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] missing: Vec<ArchiveSubject>, diagnostics: Vec<CommandDiagnostic> }, Unknown { #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] unobserved: Vec<ArchiveSubject>, diagnostics: Vec<CommandDiagnostic> } });
record!(ArchiveHold { id: OpaqueId, receipt: ArchiveReceipt, owner: PinOwner, state: ArchiveHoldState, revision: Revision, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence_refs: Vec<ArtifactRef> });
union!(ArchiveHoldState { Held {}, Released { #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] release_evidence: Vec<ArtifactRef> } });
record!(PinAcquireRequestBody { operation_id: OpaqueId, pin_id: OpaqueId, subject: ResourceSubject, owner: PinOwner, expected: ExpectedRevision, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence_refs: Vec<ArtifactRef> });
record!(PinTransitionRequestBody { operation_id: OpaqueId, pin_id: OpaqueId, expected: Revision, next: PinState, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence_refs: Vec<ArtifactRef> });
record!(PruneCandidate {
    subject: ResourceSubject,
    expected_resource_revision: Revision
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StorageEvidenceKind {
    #[serde(rename = "migra.storage_evidence")]
    StorageEvidence,
}
// Observed identities are hashes, deliberately not retained ArtifactRef /
// ResourceSubject edges: a deletion observation must not pin its deletion target.
record!(StorageEvidence {
    kind: StorageEvidenceKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    observation: StorageEvidenceObservation
});
union!(StorageEvidenceObservation {
    Retention { view: CatalogViewKind, observed_generation: Revision, candidate_digest: Digest,
        candidate_count: UInt64Decimal, observed_scope_digest: Digest },
    Removal { subject_digest: Digest, materialization_generation: Revision,
        operation_id: OpaqueId, marker_digest: Digest, observation: RemovalObservation }
});
union!(RemovalObservation {
    Deleted { fs_profile: OpaqueId }, Missing { fs_profile: OpaqueId }, Unknown {}
});
record!(PruneProposal { id: OpaqueId, catalog_generation: Revision, candidates: Vec<PruneCandidate>, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] retention_evidence: Vec<ArtifactRef>, scope_digest: Digest });
union!(PruneDecision { Eligible { proposal: PruneProposal }, Blocked { #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] pins: Vec<OpaqueId>, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence_refs: Vec<ArtifactRef>, diagnostics: Vec<CommandDiagnostic> } });
union!(PruneItemResult { Deleted { subject: ResourceSubject, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> }, Missing { subject: ResourceSubject, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> }, Retained { subject: ResourceSubject, diagnostics: Vec<CommandDiagnostic> }, Unknown { subject: ResourceSubject, tombstone_id: OpaqueId, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] evidence: Vec<ArtifactRef> } });
record!(PruneResult { prune_id: OpaqueId, items: Vec<PruneItemResult>, catalog_revision: Revision });

union!(StoreOperationObservation {
    NotRecorded {}, Committed { result: StoreOperationResult, revision: Revision }, Rejected { error: crate::foundation::PortErrorDto },
    Unknown { operation_id: OpaqueId, evidence_refs: Vec<ArtifactRef>, #[serde(skip_serializing_if = "Option::is_none")] #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))] partial: Option<StoreOperationResult> }
});
union!(StoreOperationResult {
    RequestReserved { request: Box<StorageRequestDocument> },
    SourceCaptured { snapshot: CapturedSourceSnapshot }, BlobPublished { publication: BlobPublish }, ArtifactPublished { publication: ArtifactPublication },
    ProjectWritten { record: ProjectRecord }, ProjectBatchWritten { batch: ProjectBatchResult }, PinChanged { pin: PinRecord }, PruneApplied { result: PruneResult },
    StagingAborted { disposition: StagingDisposition }, ArchiveFetched { result: ArchiveFetched }, SourceWritten { report: SourceWriteReport }, ExplicitOutputWritten { report: ExplicitOutputReport }
});

union!(StorageRequestDocument {
    ProjectInitialization { reservation: ProjectInitializationReservation },
    ProjectInitializationSuperseded { supersession: ProjectInitializationSupersession },
    ProjectInitializationFiles { recipe: ProjectInitializationFileRecipe },
    ProjectInitializationResult { receipt: ProjectCreationReceipt },
    ProjectInitializationAdoption { adoption: ProjectInitializationAdoption },
    ProjectInitializationCompleted { completion: ProjectInitializationCompletion },
    ManagementPrepared { preparation: ManagementPreparation },
    SourceWrite { operation_id: OpaqueId, project_id: OpaqueId, worktree_id: OpaqueId, root_locator: OpaqueId, root_identity: Digest, before_limit: UInt64Decimal,
        files: Vec<SourceFileWrite>, #[serde(skip_serializing_if = "Option::is_none")] view: Option<SourceViewCondition>, runtime_pin_ids: Vec<OpaqueId> },
    SourceFilePrepared { operation_id: OpaqueId, path: SourcePath, content: BlobRef, preparation: SourceFilePreparation },
    SourceFileObserved { operation_id: OpaqueId, item: SourceWriteItem },
    ExplicitOutput { operation_id: OpaqueId, root_locator: OpaqueId, path: SourcePath, content: BlobRef, root_identity: Digest },
    OutputPrepared { operation_id: OpaqueId, native_identity: Digest },
    OutputObserved { operation_id: OpaqueId, native_identity: Digest, source_revision: Revision },
    ArtifactPublication { operation_id: OpaqueId, artifact: ArtifactRef, content: BlobRef, closure: StoredClosure, expected: ExpectedRevision },
    Prune { operation_id: OpaqueId, proposal: PruneProposal, expected_generation: Revision },
    PruneEvidence { operation_id: OpaqueId, candidates: Vec<PruneCandidate>, document: StorageEvidence }
});
// Exact first-selected bytes are retained inline before publication. They must
// be admitted through the fixed codecs on recovery; these carriers are no grant.
record!(ManagementPreparedDocument {
    key: ProjectRecordKey,
    schema: SchemaRef,
    artifact: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(length(max = 1048576)))]
    bytes: Vec<u8>
});

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DocumentEditIntentKind {
    #[serde(rename = "migra.document_edit_intent")]
    Edit,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DocumentEditIntent {
    pub kind: DocumentEditIntentKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub format_revision: u32,
    pub project: OpaqueId,
    pub worktree: OpaqueId,
    pub meaning: Digest,
    pub destination: SourcePath,
    pub expected: ExpectedRevision,
    pub bytes: String,
    pub original_revision: Revision,
    pub semantic_digest: Digest,
    pub profile: crate::release::ProfileRef,
    pub authored_kind: String,
    pub changed: bool,
}
record!(ManagementPreparation {
    result: ArtifactRef,
    #[cfg_attr(feature = "schema", schemars(length(max = 1048576)))]
    result_bytes: Vec<u8>,
    #[cfg_attr(feature = "schema", schemars(length(max = 3)))]
    documents: Vec<ManagementPreparedDocument>,
    completed_at: crate::foundation::Timestamp
});
// Stored inline in the host runtime's original operation journal. Proposed IDs
// become authoritative only when this exact reservation is durably selected.
record!(ProjectInitializationReservation {
    request_id: OpaqueId,
    intent_digest: Digest,
    operation_id: OpaqueId,
    project_id: OpaqueId,
    source_root: OpaqueId,
    host_authority: ArtifactRef,
    template_profile: ArtifactRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_project_id: Option<OpaqueId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>
});
record!(ProjectInitializationFileRecipe {
    reservation: ProjectInitializationReservation,
    reservation_revision: Revision,
    bound_meaning_digest: Digest,
    files: Vec<SourceFileWrite>
});
record!(ProjectInitializationSupersession {
    previous: ProjectInitializationReservation,
    previous_revision: Revision,
    replacement: ProjectInitializationReservation
});
record!(ProjectInitializationAdoption {
    receipt: ArtifactRef,
    lock_pin: OpaqueId,
    receipt_pin: OpaqueId,
    owner: PinOwner
});
record!(ProjectInitializationCompletion {
    receipt: ArtifactRef,
    adoption_operation: OpaqueId,
    project_operation: OpaqueId,
    project_revision: Revision
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProjectCatalogDescriptorKind {
    #[serde(rename = "migra.project_catalog")]
    ProjectCatalog,
}
record!(ProjectCatalogDescriptor {
    kind: ProjectCatalogDescriptorKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    project_id: OpaqueId,
    host_id: OpaqueId,
    host_authority: ArtifactRef,
    location: CatalogLocation,
    profile: CatalogProfile,
    schemas: crate::domain::SchemaClosure,
    creation_operation_id: OpaqueId,
    creation_revision: Revision
});
record!(ProjectCreatedFile {
    path: SourcePath,
    blob: BlobRef,
    source_revision: Revision
});
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ProjectCreationReceiptKind {
    #[serde(rename = "migra.project_creation")]
    ProjectCreation,
}
record!(ProjectCreationReceipt {
    kind: ProjectCreationReceiptKind,
    #[cfg_attr(feature="schema",schemars(range(min=1,max=1)))]
    format_version: u32,
    reservation: ProjectInitializationReservation,
    reservation_revision: Revision,
    bound_meaning_digest: Digest,
    catalog: ArtifactRef,
    lock: ArtifactRef,
    #[cfg_attr(feature="schema",schemars(length(min=1)))]
    files: Vec<ProjectCreatedFile>,
    execution_eligible: bool,
    #[cfg_attr(feature="schema",schemars(extend("uniqueItems"=true),inner(length(min=1))))]
    missing_pins: Vec<String>,
    completed_at: crate::foundation::Timestamp
});
record!(SourceBeforeimage {
    blob: BlobRef,
    source_revision: Revision,
    native_identity: Digest
});
union!(SourceFilePreparation {
    Unchanged { before: SourceBeforeimage },
    Create { native_identity: Digest },
    Replace { before: SourceBeforeimage, native_identity: Digest }
});

// Catalog-owned revisions and final rows are bound inside the committing
// transaction. Callers never guess the revision of a future successful commit.
union!(CatalogResultTemplate {
    SourceCaptured { snapshot: Box<CapturedSourceSnapshot>, publication_pin: OpaqueId },
    BlobPublished { blob: BlobRef, durability: DurableCommitEvidence, publication_pin: OpaqueId },
    ArtifactPublished { artifact: ArtifactRef, closure: StoredClosure, publication_pin: OpaqueId },
    ProjectWritten { key: ProjectRecordKey },
    ProjectBatchWritten { keys: Vec<ProjectRecordKey> },
    PinChanged { id: OpaqueId },
    PruneApplied { prune_id: OpaqueId, items: Vec<PruneItemResult> },
    Fixed { result: Box<StoreOperationResult> }
});

record!(CatalogLocation {
    root_locator: OpaqueId,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), regex(pattern = r"^[^/\\\u0000:]+$"), extend("not" = {"enum":[".",".."]})))]
    relative_name: String
});
record!(CatalogProfile { id: OpaqueId, #[cfg_attr(feature = "schema", schemars(range(min = 1)))] format_revision: u32, reader_schema: SchemaRef, #[serde(skip_serializing_if = "Option::is_none")] writer_schema: Option<SchemaRef>, engine_version: String, engine_source_id: String, build_provenance: ArtifactRef, fs_profile: OpaqueId });
union!(CatalogViewKind { Project { project_id: OpaqueId }, Runtime { owner: OpaqueId } });
label!(CatalogNamespace {
    Draft,
    Context,
    CompileAttempt,
    RequestReceipt,
    ArtifactIndex,
    ArtifactNamedRef,
    Projection,
    EnvironmentName,
    TargetName,
    BindingName,
    ContextForWorktree,
    Environment,
    Target,
    Binding,
    Scope,
    Graph,
    SupportEntry,
    Waiver,
    Squash,
    Installation,
    Selection,
    Resource,
    Pin,
    Tombstone,
    Operation
});
union!(CatalogKey { Project { key: ProjectRecordKey }, Installation { id: OpaqueId }, Selection { name: OpaqueId }, Resource { subject: ResourceSubject }, Pin { id: OpaqueId }, Tombstone { id: OpaqueId }, Operation { id: OpaqueId } });
record!(CatalogRecord {
    key: CatalogKey,
    body: CatalogBody,
    revision: Revision
});
union!(CatalogBody { Content { schema: SchemaRef, payload: ArtifactRef, references: Vec<ResourceSubject> }, Resource { value: ResourceRecord }, Pin { value: PinRecord }, Tombstone { value: TombstoneRecord }, Operation { value: CatalogOperationObservation } });
record!(CatalogReadCondition {
    key: CatalogKey,
    expected: ExpectedRevision
});
record!(CatalogPut {
    key: CatalogKey,
    body: CatalogBody,
    expected: ExpectedRevision
});
union!(PinCommand { Acquire { request: PinAcquireRequestBody }, Transition { request: PinTransitionRequestBody } });
record!(ResourceRecord { subject: ResourceSubject, revision: Revision, materialization_generation: Revision, closure_members: Vec<ResourceSubject>, state: ResourceState, materialization_evidence: Vec<ArtifactRef> });
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum MaterializationMarkerKind {
    #[serde(rename = "migra.materialization_marker")]
    MaterializationMarker,
}
record!(MaterializationMarker {
    kind: MaterializationMarkerKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    format_version: u32,
    subject: ResourceSubject,
    materialization_generation: Revision,
    content: BlobRef,
    fs_profile: OpaqueId
});
union!(ResourceState { Reserved { operation_id: OpaqueId }, Available {}, NotMaterialized { operation_id: OpaqueId, evidence: Vec<ArtifactRef> }, Deleted { tombstone_id: OpaqueId } });
union!(ResourceCommand { BeginPublication { subject: ResourceSubject, original_operation_id: OpaqueId, expected: ExpectedRevision, #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))] closure_members: Vec<ResourceSubject>, publication_pin: Box<PinAcquireRequestBody> }, ConfirmPublication { subject: ResourceSubject, original_operation_id: OpaqueId, expected: Revision, #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] materialization_evidence: Vec<ArtifactRef> }, AbortPublication { subject: ResourceSubject, expected: Revision, original_operation_id: OpaqueId, #[cfg_attr(feature = "schema", schemars(length(min = 1), extend("uniqueItems" = true)))] no_publication_evidence: Vec<ArtifactRef> } });
record!(TombstoneRecord { id: OpaqueId, prune_id: OpaqueId, subject: ResourceSubject, expected_resource_revision: Revision, state: TombstoneState, revision: Revision, retention_evidence: Vec<ArtifactRef> });
union!(TombstoneState { Prepared {}, DeleteUnknown { evidence: Vec<ArtifactRef> }, Deleted { evidence: Vec<ArtifactRef> }, Missing { evidence: Vec<ArtifactRef> } });
record!(TombstonePrepare { id: OpaqueId, prune_id: OpaqueId, subject: ResourceSubject, expected_resource_revision: Revision, retention_evidence: Vec<ArtifactRef> });
union!(TombstoneCommand { Prepare { record: TombstonePrepare, expected_generation: Revision }, Resolve { id: OpaqueId, expected: Revision, next: TombstoneState } });
record!(CatalogSnapshot { generation: Revision, records: Vec<CatalogRecord>, #[serde(skip_serializing_if = "Option::is_none")] next_cursor: Option<String> });
record!(CatalogCommit {
    generation: Revision,
    changed: Vec<CatalogRecord>,
    // Final snapshots of requested mutation keys, including successful no-ops.
    // These are journaled with the commit so a later replay never reads newer rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    observed: Vec<CatalogRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    store_result: Option<Box<StoreOperationResult>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_ref: Option<ArtifactRef>
});
union!(CatalogOperationObservation { NotRecorded {}, Committed { commit: Box<CatalogCommit>, payload_digest: Digest }, Rejected { error: CatalogError, payload_digest: Digest }, Unknown { operation_id: OpaqueId } });
union!(CatalogRollback { Confirmed {}, Unknown { #[serde(skip_serializing_if = "Option::is_none")] #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))] operation_id: Option<OpaqueId> } });
label!(CatalogErrorCode {
    Invalid,
    Missing,
    UnsupportedProfile,
    Inaccessible,
    Conflict,
    IdentityChanged,
    Busy,
    BudgetExceeded,
    Corrupt,
    StorageUnavailable,
    Internal
});
label!(CatalogPhase {
    BeforeTransaction,
    TransactionOpen,
    CommitRequested,
    Recovery
});
label!(CatalogRetry {
    Never,
    AfterDependencyRepair,
    ReconcileOriginal,
    SameRead
});
record!(CatalogError { code: CatalogErrorCode, message: String, #[serde(skip_serializing_if = "Option::is_none")] record_key: Option<Box<CatalogKey>>, #[serde(skip_serializing_if = "Option::is_none")] observed_revision: Option<Revision>, phase: CatalogPhase, retry: CatalogRetry });

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CatalogCommitOutcome<T> {
    Committed {
        value: T,
        revision: Revision,
    },
    Unchanged {
        value: T,
        revision: Revision,
    },
    Rejected {
        error: CatalogError,
    },
    Unknown {
        operation_id: OpaqueId,
        reconcile_key: String,
    },
}

// A declarative atomic catalog transaction, usable by conformance tools.
// It is not a transaction executor and contains no native connection.
record!(CatalogTransactionSpec { view: CatalogViewKind, operation_id: OpaqueId, payload_digest: Digest, #[serde(skip_serializing_if = "Option::is_none")] expected_generation: Option<Revision>, checks: Vec<CatalogReadCondition>, puts: Vec<CatalogPut>, pins: Vec<PinCommand>, resources: Vec<ResourceCommand>, tombstones: Vec<TombstoneCommand>, #[serde(skip_serializing_if = "Option::is_none")] store_result: Option<CatalogResultTemplate>, #[serde(skip_serializing_if = "Option::is_none")] result_ref: Option<ArtifactRef> });

// Closed schema root for every storage carrier family. It carries values only;
// it does not select a backend or perform a storage operation.
union!(StorageProtocolDocument {
    StoredRequest { value: StorageRequestDocument },
    SourceManifest { value: SourceSnapshotManifest },
    SourceEntryRequest { value: SourceEntryRequest }, SourceSnapshot { value: CapturedSourceSnapshot },
    SourceFileWrite { value: SourceFileWrite }, SourceViewCondition { value: SourceViewCondition },
    SourceWriteReport { value: SourceWriteReport }, ExplicitOutputReport { value: ExplicitOutputReport },
    ReadRange { value: ReadRange }, ReadChunk { value: ReadChunk }, UploadChunk { value: UploadChunk }, UploadProgress { value: UploadProgress },
    StoredClosure { value: StoredClosure }, RuntimeSubject { value: RuntimeSubject }, PinRecord { value: PinRecord },
    NamedArtifactRef { value: NamedArtifactRefRecord }, EnvironmentName { value: EnvironmentNameIndexRecord },
    TargetName { value: TargetNameIndexRecord }, BindingName { value: BindingNameIndexRecord }, WorktreeContext { value: ContextForWorktreeIndexRecord },
    ProjectRecord { value: ProjectRecord }, ProjectNameLookup { value: ProjectNameLookup }, ProjectPage { value: ProjectRecordPage }, ProjectFilter { value: ProjectRecordFilter },
    ArchiveReceipt { value: ArchiveReceipt }, ArchiveVerification { value: ArchiveVerification }, ArchiveHold { value: ArchiveHold },
    PruneDecision { value: PruneDecision }, PruneResult { value: PruneResult }, StoreOperation { value: StoreOperationObservation },
    CatalogLocation { value: CatalogLocation }, CatalogProfile { value: CatalogProfile }, MaterializationMarker { value: MaterializationMarker },
    CatalogTransaction { value: CatalogTransactionSpec }, CatalogSnapshot { value: CatalogSnapshot },
    CatalogCommit { value: CatalogCommitOutcome<CatalogCommit> }, CatalogOperation { value: CatalogOperationObservation }, CatalogRollback { value: CatalogRollback }
});

label!(PinPhase {
    Pending,
    Active,
    Held,
    Released
});
label!(PinTransitionEvidence {
    BindingEstablished,
    ObligationRetained,
    ObligationEnded,
    OriginalEffectConfirmedAbsent
});
record!(PinTransitionRule {
    from: PinPhase,
    to: PinPhase,
    evidence: PinTransitionEvidence
});

/// All allowed transitions. Exact replay is separately Unchanged; a released
/// pin never starts another generation and the owner never changes in place.
pub const PIN_TRANSITION_RULES: &[PinTransitionRule] = &[
    PinTransitionRule {
        from: PinPhase::Pending,
        to: PinPhase::Active,
        evidence: PinTransitionEvidence::BindingEstablished,
    },
    PinTransitionRule {
        from: PinPhase::Pending,
        to: PinPhase::Held,
        evidence: PinTransitionEvidence::ObligationRetained,
    },
    PinTransitionRule {
        from: PinPhase::Pending,
        to: PinPhase::Released,
        evidence: PinTransitionEvidence::OriginalEffectConfirmedAbsent,
    },
    PinTransitionRule {
        from: PinPhase::Active,
        to: PinPhase::Held,
        evidence: PinTransitionEvidence::ObligationRetained,
    },
    PinTransitionRule {
        from: PinPhase::Active,
        to: PinPhase::Released,
        evidence: PinTransitionEvidence::ObligationEnded,
    },
    PinTransitionRule {
        from: PinPhase::Held,
        to: PinPhase::Active,
        evidence: PinTransitionEvidence::BindingEstablished,
    },
    PinTransitionRule {
        from: PinPhase::Held,
        to: PinPhase::Released,
        evidence: PinTransitionEvidence::ObligationEnded,
    },
];

label!(GcRaceWinner {
    PinAcquired,
    TombstonePrepared
});
label!(GcRaceResult {
    PinCommittedPruneConflicts,
    TombstoneCommittedPinAndPublicationConflict
});
record!(GcRaceRule {
    winner: GcRaceWinner,
    result: GcRaceResult
});
pub const GC_RACE_RULES: &[GcRaceRule] = &[
    GcRaceRule {
        winner: GcRaceWinner::PinAcquired,
        result: GcRaceResult::PinCommittedPruneConflicts,
    },
    GcRaceRule {
        winner: GcRaceWinner::TombstonePrepared,
        result: GcRaceResult::TombstoneCommittedPinAndPublicationConflict,
    },
];

label!(ProjectBatchRequirement {
    NonemptyWrites,
    UniqueWriteKeys,
    InnerOperationMatches,
    InnerProjectMatches,
    InnerCallContextMatches,
    ReadConditionsAgree,
    WriteAndReadExpectationsAgree,
    EntityAndIndexTransitionsTogether,
    PayloadKindAndKeyAgree,
    RuntimePinsPresecured,
    AllCasInOneTransaction,
    ReturnRecordsInInputOrder,
    ResultRevisionEqualsCommit,
});
pub const PROJECT_BATCH_REQUIREMENTS: &[ProjectBatchRequirement] = &[
    ProjectBatchRequirement::NonemptyWrites,
    ProjectBatchRequirement::UniqueWriteKeys,
    ProjectBatchRequirement::InnerOperationMatches,
    ProjectBatchRequirement::InnerProjectMatches,
    ProjectBatchRequirement::InnerCallContextMatches,
    ProjectBatchRequirement::ReadConditionsAgree,
    ProjectBatchRequirement::WriteAndReadExpectationsAgree,
    ProjectBatchRequirement::EntityAndIndexTransitionsTogether,
    ProjectBatchRequirement::PayloadKindAndKeyAgree,
    ProjectBatchRequirement::RuntimePinsPresecured,
    ProjectBatchRequirement::AllCasInOneTransaction,
    ProjectBatchRequirement::ReturnRecordsInInputOrder,
    ProjectBatchRequirement::ResultRevisionEqualsCommit,
];
