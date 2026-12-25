//! Physical ordinary bytes, below catalog linearization. The caller acquires a
//! pending publication pin before begin, supplies the reserved generation, and
//! retains the returned writer guard through catalog confirmation. This module
//! never interprets a reference or a successful rename as that confirmation.
use crate::diagnostics::*;
use crate::errors::ObjectValidationError as V;
use migra_app::{
    foundation::{CallContext, PortError, PortFuture},
    storage::{ArtifactReader, ReadChunk, ReadRange},
};
use migra_contracts::{
    self as wire, codec,
    commands::CodecLimits,
    storage::{MaterializationMarker, ResourceSubject},
    storage_codec,
};
use migra_core::{OperationId, Phase};
use migra_platform::{
    local::{
        OpenFile, StagedDirectory,
        catalog::{ManagedDirectory, ResourceWriterGuard},
        flat_removal::{MissingTree, RemovalAdmission, RemovalCompletion, RemovalEntry},
    },
    paths::native_path,
    *,
};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};

const MARKER_LIMIT: u64 = 65536;

pub struct ObjectBytes<E: StoreDiagnostics> {
    root: Arc<ManagedDirectory>,
    diagnostics: Arc<E>,
}
pub struct PendingObject<E: StoreDiagnostics> {
    stage: StagedDirectory,
    root: Arc<ManagedDirectory>,
    marker: MaterializationMarker,
    marker_ref: wire::ArtifactRef,
    operation_id: OperationId,
    call: CallContext,
    diagnostics: Arc<E>,
    accepted: u64,
    chunks: BTreeMap<u64, u64>,
    poisoned: bool,
    // Drop the data descriptors before releasing the cooperating writer barrier.
    guard: ResourceWriterGuard,
}
pub struct PhysicalObject {
    pub marker: MaterializationMarker,
    pub marker_ref: wire::ArtifactRef,
    pub durability: NativeDurability,
    _guard: ResourceWriterGuard,
}
/// A checked original object under its resource writer barrier. The owning
/// prune transaction must commit its tombstone before calling remove.
pub struct PreparedObjectRemoval {
    admission: RemovalAdmission,
}
pub struct ObjectRemoval {
    state: ObjectRemovalState,
}
enum ObjectRemovalState {
    Missing(MissingTree),
    Completed(RemovalCompletion),
}
pub enum ObjectRemovalStatus<'a> {
    Missing { durability: &'a NativeDurability },
    Completed { outcome: &'a FsMutation<()> },
}
impl PreparedObjectRemoval {
    pub fn was_missing(&self) -> bool {
        matches!(self.admission, RemovalAdmission::Missing(_))
    }
    pub fn remove(self) -> ObjectRemoval {
        ObjectRemoval {
            state: match self.admission {
                RemovalAdmission::Present(plan) => ObjectRemovalState::Completed(plan.remove()),
                RemovalAdmission::Missing(missing) => ObjectRemovalState::Missing(missing),
            },
        }
    }
}
impl ObjectRemoval {
    /// Keep this owner alive through catalog resolution; dropping it releases
    /// the original resource writer guard even for rejected/unknown removal.
    pub fn status(&self) -> ObjectRemovalStatus<'_> {
        match &self.state {
            ObjectRemovalState::Missing(missing) => ObjectRemovalStatus::Missing {
                durability: missing.durability(),
            },
            ObjectRemovalState::Completed(completion) => ObjectRemovalStatus::Completed {
                outcome: completion.outcome(),
            },
        }
    }
}
#[must_use]
pub enum ObjectPublication {
    Published {
        object: PhysicalObject,
    },
    Existing {
        object: PhysicalObject,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        operation_id: OperationId,
        marker_ref: wire::ArtifactRef,
    },
}
pub struct ObjectReader<E: StoreDiagnostics> {
    file: OpenFile,
    marker_file: OpenFile,
    marker: MaterializationMarker,
    operation_id: Option<OperationId>,
    subject: ResourceSubject,
    call: CallContext,
    diagnostics: Arc<E>,
}

fn semantic(reason: V) -> StoreFailureSource {
    StoreFailureSource::Validation(reason)
}
fn report<E: StoreDiagnostics>(
    diagnostics: &E,
    source: StoreFailureSource,
    scope: StoreDiagnosticScope,
    phase: Phase,
    operation_id: Option<&OperationId>,
    subject: Option<&ResourceSubject>,
    call: &CallContext,
) -> PortError {
    diagnostics.issue(StoreDiagnosticRequest {
        source,
        scope,
        phase,
        operation_id: operation_id.cloned(),
        subject: subject.cloned(),
        call: call.clone(),
    })
}
fn limit(call: &CallContext, key: &str) -> u64 {
    call.budget
        .limits
        .iter()
        .find(|(name, _)| name.as_str() == key)
        .map(|(_, value)| *value)
        .unwrap_or(0)
}
fn native(call: &CallContext, operation: Option<&OperationId>) -> PlatformContext {
    let deadline_monotonic_ns = call.deadline.map(|deadline| {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        migra_platform::startup::monotonic_ns()
            .saturating_add(u64::try_from(remaining.as_nanos()).unwrap_or(u64::MAX))
    });
    let id = operation
        .map(|id| id.as_str().as_bytes().to_vec())
        .unwrap_or_else(|| format!("read:{}", call.correlation_id.as_str()).into_bytes());
    PlatformContext {
        operation_id: NativeOperationId(id),
        deadline_monotonic_ns,
        max_read_bytes: limit(call, "store.read_bytes"),
        max_write_bytes: limit(call, "store.write_bytes"),
        max_entries: limit(call, "store.entries"),
        max_processes: 0,
    }
}
fn relative(name: &str) -> RelativePath {
    RelativePath {
        segments: vec![native_path(name.as_ref())],
    }
}
fn subject_name(subject: &ResourceSubject) -> Result<String, V> {
    storage_codec::retained_object_name(subject).map_err(|_| V::InvalidDescriptor)
}
pub(crate) fn marker_document(
    marker: &MaterializationMarker,
) -> Result<(Vec<u8>, wire::ArtifactRef), V> {
    let value = serde_json::to_value(marker).map_err(|_| V::InvalidDescriptor)?;
    storage_codec::validate_materialization_marker(&value).map_err(|_| V::InvalidDescriptor)?;
    let document = codec::canonical_json(storage_codec::MATERIALIZATION_MARKER_DOMAIN, &value)
        .map_err(|_| V::InvalidDescriptor)?;
    if document.bytes.len() as u64 > MARKER_LIMIT {
        return Err(V::BudgetExceeded);
    }
    let reference = wire::ArtifactRef {
        kind: "migra.materialization_marker".into(),
        format_revision: 1,
        digest: document.digest,
        byte_length: wire::UInt64Decimal(document.bytes.len().to_string()),
    };
    Ok((document.bytes, reference))
}
fn digest_text(bytes: &[u8; 32]) -> String {
    format!(
        "sha256:{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

/// How long to pause before trying again what another command holds.
const PAUSE: Duration = Duration::from_millis(20);

/// Commands that store the same bytes take turns. Each one holds the lock only
/// while it stores or removes them, so this waits until the deadline of the call.
fn writer(
    root: &ManagedDirectory,
    name: &str,
    context: &PlatformContext,
    call: &CallContext,
) -> Result<ResourceWriterGuard, PlatformError> {
    loop {
        match root.acquire_resource_writer(name, context) {
            Err(error)
                if error.code == PlatformErrorCode::Busy
                    && (call.deadline).is_some_and(|end| Instant::now() + PAUSE < end) =>
            {
                std::thread::sleep(PAUSE);
            }
            result => return result,
        }
    }
}

impl<E: StoreDiagnostics + 'static> ObjectBytes<E> {
    /// Verify the fixed ownership marker without rehashing a possibly large
    /// payload that is about to be deleted. Missing files are admissible only
    /// for the caller's original bounded tombstone recovery.
    pub fn prepare_remove(
        &self,
        subject: ResourceSubject,
        generation: wire::Revision,
        expected_marker: wire::ArtifactRef,
        operation_id: OperationId,
        call: CallContext,
    ) -> Result<PreparedObjectRemoval, PortError> {
        let fail = |source| {
            report(
                &*self.diagnostics,
                source,
                StoreDiagnosticScope::FixedBytes,
                Phase::Materialization,
                Some(&operation_id),
                Some(&subject),
                &call,
            )
        };
        if expected_marker.kind != "migra.materialization_marker"
            || expected_marker.format_revision != 1
        {
            return Err(fail(semantic(V::UnsupportedMarker)));
        }
        let name = subject_name(&subject).map_err(|code| fail(semantic(code)))?;
        let context = native(&call, Some(&operation_id));
        let guard = writer(&self.root, &name[7..], &context, &call)
            .map_err(|e| fail(StoreFailureSource::Native(e)))?;
        let admission = self
            .root
            .prepare_flat_removal(
                relative(&name),
                vec![
                    RemovalEntry {
                        name: native_path("payload".as_ref()),
                        max_bytes: u64::MAX,
                    },
                    RemovalEntry {
                        name: native_path("marker.json".as_ref()),
                        max_bytes: MARKER_LIMIT,
                    },
                ],
                guard,
                &name[7..],
                context,
            )
            .map_err(|e| fail(StoreFailureSource::Native(e)))?;
        if let RemovalAdmission::Present(plan) = &admission {
            match plan.file(b"marker.json") {
                Some(file) => {
                    let (marker, _) = checked_marker(
                        file,
                        &subject,
                        &generation,
                        &expected_marker,
                        self.root.profile_id(),
                        &fail,
                    )?;
                    if let Some(payload) = plan.file(b"payload") {
                        let expected = marker
                            .content
                            .byte_length
                            .0
                            .parse::<u64>()
                            .map_err(|_| fail(semantic(V::InvalidDescriptor)))?;
                        let observed = payload
                            .observe()
                            .map_err(|e| fail(StoreFailureSource::Native(e)))?
                            .byte_length;
                        if expected != observed {
                            return Err(fail(semantic(V::LengthMismatch { expected, observed })));
                        }
                    }
                }
                None if plan.file(b"payload").is_some() => {
                    return Err(fail(semantic(V::MarkerMismatch)));
                }
                None => {}
            }
        }
        Ok(PreparedObjectRemoval { admission })
    }
    pub fn source_reader(
        &self,
        root: &migra_platform::local::source::SourceDirectory,
        operation: &OperationId,
        call: &CallContext,
    ) -> Result<migra_platform::local::source::SourceReaderGuard, PortError> {
        root.acquire_reader(&self.root, &native(call, Some(operation)))
            .map_err(|error| {
                report(
                    &*self.diagnostics,
                    StoreFailureSource::Native(error),
                    StoreDiagnosticScope::SnapshotCapture,
                    Phase::Materialization,
                    Some(operation),
                    None,
                    call,
                )
            })
    }
    pub fn source_writer(
        &self,
        root: &migra_platform::local::source::SourceDirectory,
        operation: &OperationId,
        call: &CallContext,
    ) -> Result<migra_platform::local::source::SourceWriterGuard, PortError> {
        root.acquire_writer(&self.root, &native(call, Some(operation)))
            .map_err(|error| {
                report(
                    &*self.diagnostics,
                    StoreFailureSource::Native(error),
                    StoreDiagnosticScope::SourceWrite,
                    Phase::Materialization,
                    Some(operation),
                    None,
                    call,
                )
            })
    }
    pub fn lock_operation(
        &self,
        operation: &OperationId,
        call: &CallContext,
    ) -> Result<ResourceWriterGuard, PortError> {
        let identity = codec::canonical_json(
            "migra/storage-operation-guard/1/jcs-rfc8785-v1",
            &serde_json::json!({"operation_id":operation.as_str()}),
        )
        .expect("validated scalar identity");
        let context = native(call, Some(operation));
        writer(&self.root, &identity.digest.0[7..], &context, call).map_err(|error| {
            report(
                &*self.diagnostics,
                StoreFailureSource::Native(error),
                StoreDiagnosticScope::Publication,
                Phase::BeforeDispatch,
                Some(operation),
                None,
                call,
            )
        })
    }
    /// Complete original bytes without rerunning their producer after a lost
    /// native acknowledgement. The returned object retains the writer barrier.
    pub fn finish_and_resync(&self, pending: PendingObject<E>) -> ObjectPublication {
        if !Arc::ptr_eq(&self.root, &pending.root) {
            return ObjectPublication::Rejected {
                error: report(
                    &*self.diagnostics,
                    semantic(V::InvalidDescriptor),
                    StoreDiagnosticScope::Publication,
                    Phase::BeforeDispatch,
                    Some(&pending.operation_id),
                    Some(&pending.marker.subject),
                    &pending.call,
                ),
            };
        }
        let operation_id = pending.operation_id.clone();
        let subject = pending.marker.subject.clone();
        let generation = pending.marker.materialization_generation.clone();
        let marker_ref = pending.marker_ref.clone();
        let call = pending.call.clone();
        match pending.finish() {
            ObjectPublication::Published { object }
                if matches!(object.durability, NativeDurability::Confirmed { .. }) =>
            {
                return ObjectPublication::Published { object };
            }
            ObjectPublication::Published { object } | ObjectPublication::Existing { object } => {
                drop(object)
            }
            rejected @ ObjectPublication::Rejected { .. } => return rejected,
            ObjectPublication::Unknown { .. } => {}
        }
        match self.resync_existing(
            subject,
            generation,
            marker_ref.clone(),
            operation_id.clone(),
            call,
        ) {
            Ok(object) => ObjectPublication::Published { object },
            Err(_) => ObjectPublication::Unknown {
                operation_id,
                marker_ref,
            },
        }
    }
    pub fn profile_id(&self) -> &str {
        self.root.profile_id()
    }

    /// Recover a complete private original stage, verifying its fixed marker and
    /// whole payload before publication. Partial or foreign stages stay intact.
    pub fn recover_original_stage(
        &self,
        marker: MaterializationMarker,
        operation_id: OperationId,
        call: CallContext,
    ) -> ObjectPublication {
        let (expected_bytes, marker_ref) = match marker_document(&marker) {
            Ok(value) => value,
            Err(reason) => {
                return ObjectPublication::Rejected {
                    error: report(
                        &*self.diagnostics,
                        semantic(reason),
                        StoreDiagnosticScope::DescriptorAdmission,
                        Phase::BeforeDispatch,
                        Some(&operation_id),
                        Some(&marker.subject),
                        &call,
                    ),
                };
            }
        };
        let unknown = || ObjectPublication::Unknown {
            operation_id: operation_id.clone(),
            marker_ref: marker_ref.clone(),
        };
        if marker.fs_profile.0 != self.root.profile_id() {
            return unknown();
        }
        let Ok(name) = subject_name(&marker.subject) else {
            return unknown();
        };
        let context = native(&call, Some(&operation_id));
        let Ok(guard) = writer(&self.root, &name[7..], &context, &call) else {
            return unknown();
        };
        let Ok(stage) = self.root.recover_owned_payload_stage(context) else {
            return unknown();
        };
        let Ok(expected_length) = marker.content.byte_length.0.parse::<u64>() else {
            return unknown();
        };
        if stage.registered_length(&relative("payload")).ok() != Some(expected_length)
            || stage.registered_length(&relative("marker.json")).ok()
                != Some(expected_bytes.len() as u64)
        {
            return unknown();
        }
        let pending = PendingObject {
            stage,
            root: Arc::clone(&self.root),
            marker,
            marker_ref,
            operation_id,
            call,
            diagnostics: Arc::clone(&self.diagnostics),
            accepted: expected_length,
            chunks: BTreeMap::new(),
            poisoned: false,
            guard,
        };
        self.finish_and_resync(pending)
    }
    pub fn new(root: ManagedDirectory, diagnostics: Arc<E>) -> Self {
        Self {
            root: Arc::new(root),
            diagnostics,
        }
    }

    /// Has one resource alone among the commands that store or remove it. Taken
    /// before reading its state, the state cannot change until the end.
    pub(crate) fn lock(
        &self,
        subject: &ResourceSubject,
        operation_id: &OperationId,
        call: &CallContext,
    ) -> Result<ResourceWriterGuard, PortError> {
        let fail = |source, scope| {
            report(
                &*self.diagnostics,
                source,
                scope,
                Phase::BeforeDispatch,
                Some(operation_id),
                Some(subject),
                call,
            )
        };
        let name = subject_name(subject)
            .map_err(|code| fail(semantic(code), StoreDiagnosticScope::DescriptorAdmission))?;
        let context = native(call, Some(operation_id));
        writer(&self.root, &name[7..], &context, call).map_err(|error| {
            fail(
                StoreFailureSource::Native(error),
                StoreDiagnosticScope::Publication,
            )
        })
    }

    pub fn begin(
        &self,
        marker: MaterializationMarker,
        operation_id: OperationId,
        call: CallContext,
    ) -> Result<PendingObject<E>, PortError> {
        let guard = self.lock(&marker.subject, &operation_id, &call)?;
        self.begin_locked(guard, marker, operation_id, call)
    }

    /// [`Self::begin`] with the [`Self::lock`] of the marker's subject.
    pub(crate) fn begin_locked(
        &self,
        guard: ResourceWriterGuard,
        marker: MaterializationMarker,
        operation_id: OperationId,
        call: CallContext,
    ) -> Result<PendingObject<E>, PortError> {
        let fail = |source, scope| {
            report(
                &*self.diagnostics,
                source,
                scope,
                Phase::BeforeDispatch,
                Some(&operation_id),
                Some(&marker.subject),
                &call,
            )
        };
        let (marker_bytes, marker_ref) = marker_document(&marker)
            .map_err(|code| fail(semantic(code), StoreDiagnosticScope::DescriptorAdmission))?;
        if marker.fs_profile.0 != self.root.profile_id() {
            return Err(fail(
                semantic(V::WrongFilesystemProfile),
                StoreDiagnosticScope::DescriptorAdmission,
            ));
        }
        if matches!(&marker.subject, ResourceSubject::Blob { blob } if *blob != marker.content) {
            return Err(fail(
                semantic(V::SubjectMismatch),
                StoreDiagnosticScope::DescriptorAdmission,
            ));
        }
        let length = marker.content.byte_length.0.parse::<u64>().map_err(|_| {
            fail(
                semantic(V::InvalidDescriptor),
                StoreDiagnosticScope::DescriptorAdmission,
            )
        })?;
        if length
            .checked_add(marker_bytes.len() as u64)
            .is_none_or(|n| n > limit(&call, "store.write_bytes"))
            || length
                .checked_add(marker_bytes.len() as u64)
                .is_none_or(|n| n > limit(&call, "store.read_bytes"))
            || limit(&call, "store.read_bytes") == 0
            || limit(&call, "store.entries") < 2
            || (length > 0 && limit(&call, "store.chunks") == 0)
        {
            return Err(fail(
                semantic(V::BudgetExceeded),
                StoreDiagnosticScope::DescriptorAdmission,
            ));
        }
        let native_error = |error| {
            fail(
                StoreFailureSource::Native(error),
                StoreDiagnosticScope::Publication,
            )
        };
        let mut stage = match self
            .root
            .stage_owned_directory(native(&call, Some(&operation_id)))
        {
            Err(error) if error.code == PlatformErrorCode::AlreadyExists => self
                .root
                .recover_owned_payload_stage(native(&call, Some(&operation_id))),
            created => created,
        }
        .map_err(native_error)?;
        // An interrupted attempt may have stopped before any of these steps.
        for name in ["payload", "marker.json"] {
            if stage.registered_length(&relative(name)).is_err() {
                stage
                    .create_entry(StageEntry {
                        relative: relative(name),
                        kind: StageKind::RegularFile,
                        private_executable: false,
                    })
                    .map_err(native_error)?;
            }
        }
        let accepted = stage
            .registered_length(&relative("payload"))
            .map_err(native_error)?;
        let marked = stage
            .registered_length(&relative("marker.json"))
            .map_err(native_error)?;
        let mut written = vec![];
        if marked > 0 {
            written = stage
                .read_registered(
                    &relative("marker.json"),
                    NativeReadRange {
                        offset: 0,
                        max_bytes: marker_bytes.len() as u64,
                    },
                )
                .map_err(native_error)?
                .bytes;
        }
        // The original marker binds scope, generation and full expected digest.
        // Only the remainder is writable. Finish verifies all bytes before
        // registration or publication.
        if accepted > length
            || marked != written.len() as u64
            || !marker_bytes.starts_with(&written)
        {
            return Err(fail(
                semantic(V::InvalidDescriptor),
                StoreDiagnosticScope::DescriptorAdmission,
            ));
        }
        if written.len() < marker_bytes.len() {
            stage
                .append(
                    &relative("marker.json"),
                    marked,
                    &marker_bytes[written.len()..],
                )
                .map_err(native_error)?;
        }
        Ok(PendingObject {
            stage,
            root: Arc::clone(&self.root),
            marker,
            marker_ref,
            operation_id,
            call,
            diagnostics: Arc::clone(&self.diagnostics),
            accepted,
            chunks: BTreeMap::new(),
            poisoned: false,
            guard,
        })
    }

    /// The expected marker comes from the authoritative available resource row,
    /// not from the directory name or the bytes' self-declared subject.
    pub fn open(
        &self,
        subject: ResourceSubject,
        generation: wire::Revision,
        expected_marker: wire::ArtifactRef,
        call: CallContext,
    ) -> Result<ObjectReader<E>, PortError> {
        open_object(
            &self.root,
            &self.diagnostics,
            subject,
            generation,
            expected_marker,
            call,
            None,
        )
    }

    /// Explicit recovery after the original producer's guard has been released.
    /// Revalidate the original marker/data, sync both files and their namespace,
    /// and retain the new barrier until the caller confirms the catalog.
    pub fn resync_existing(
        &self,
        subject: ResourceSubject,
        generation: wire::Revision,
        expected_marker: wire::ArtifactRef,
        operation_id: OperationId,
        call: CallContext,
    ) -> Result<PhysicalObject, PortError> {
        let fail = |source| {
            report(
                &*self.diagnostics,
                source,
                StoreDiagnosticScope::Publication,
                Phase::Materialization,
                Some(&operation_id),
                Some(&subject),
                &call,
            )
        };
        let name = subject_name(&subject).map_err(|code| fail(semantic(code)))?;
        let context = native(&call, Some(&operation_id));
        let guard = writer(&self.root, &name[7..], &context, &call)
            .map_err(|e| fail(StoreFailureSource::Native(e)))?;
        let reader = open_object(
            &self.root,
            &self.diagnostics,
            subject.clone(),
            generation,
            expected_marker.clone(),
            call.clone(),
            Some(operation_id.clone()),
        )?;
        let sync_error = |error| fail(StoreFailureSource::Native(error));
        #[cfg(unix)]
        {
            reader.file.sync_snapshot().map_err(sync_error)?;
            reader.marker_file.sync_snapshot().map_err(sync_error)?;
            self.root
                .open_directory(relative(&name), &context)
                .and_then(|dir| dir.sync_metadata(&context))
                .map_err(sync_error)?;
        }
        #[cfg(windows)]
        {
            let directory = self
                .root
                .open_private_child(&name, RootMode::ExistingReadWrite, &context)
                .map_err(sync_error)?;
            directory
                .sync_member(relative("payload"), reader.file, &context)
                .map_err(sync_error)?;
            directory
                .sync_member(relative("marker.json"), reader.marker_file, &context)
                .map_err(sync_error)?;
            let _ = directory.sync_metadata(&context).map_err(sync_error)?;
        }
        let durability = self
            .root
            .sync_metadata(&context)
            .map_err(|e| fail(StoreFailureSource::Native(e)))?;
        Ok(PhysicalObject {
            marker: reader.marker,
            marker_ref: expected_marker,
            durability,
            _guard: guard,
        })
    }
}

fn checked_marker(
    marker_file: &OpenFile,
    subject: &ResourceSubject,
    generation: &wire::Revision,
    expected_marker: &wire::ArtifactRef,
    profile: &str,
    fail: &impl Fn(StoreFailureSource) -> PortError,
) -> Result<(MaterializationMarker, u64), PortError> {
    let mut bytes = Vec::new();
    loop {
        let chunk = marker_file
            .read_chunk(NativeReadRange {
                offset: bytes.len() as u64,
                max_bytes: 4096,
            })
            .map_err(|error| fail(StoreFailureSource::Native(error)))?;
        bytes.extend_from_slice(&chunk.bytes);
        if chunk.end {
            break;
        }
        if chunk.bytes.is_empty() {
            return Err(fail(semantic(V::DigestMismatch)));
        }
    }
    let value = codec::parse_json(
        &bytes,
        &CodecLimits {
            max_bytes: wire::UInt64Decimal(MARKER_LIMIT.to_string()),
            max_depth: 32,
            max_items: wire::UInt64Decimal("1024".into()),
        },
    )
    .map_err(|_| fail(semantic(V::InvalidDescriptor)))?;
    storage_codec::validate_materialization_marker(&value)
        .map_err(|_| fail(semantic(V::InvalidDescriptor)))?;
    let marker: MaterializationMarker =
        serde_json::from_value(value).map_err(|_| fail(semantic(V::InvalidDescriptor)))?;
    let (canonical, mut actual_ref) =
        marker_document(&marker).map_err(|code| fail(semantic(code)))?;
    if &actual_ref != expected_marker {
        // The installers of 0.4.0 and earlier recorded this digest.
        actual_ref.digest =
            codec::domain_digest("migra.materialization_marker/1/jcs-rfc8785-v1", &canonical)
                .map_err(|_| fail(semantic(V::InvalidDescriptor)))?;
    }
    if canonical != bytes || &actual_ref != expected_marker {
        return Err(fail(semantic(V::MarkerMismatch)));
    }
    if &marker.subject != subject
        || matches!(subject, ResourceSubject::Blob { blob } if *blob != marker.content)
    {
        return Err(fail(semantic(V::SubjectMismatch)));
    }
    if &marker.materialization_generation != generation {
        return Err(fail(semantic(V::GenerationMismatch {
            expected: generation.clone(),
            observed: marker.materialization_generation,
        })));
    }
    if marker.fs_profile.0 != profile {
        return Err(fail(semantic(V::WrongFilesystemProfile)));
    }
    Ok((marker, bytes.len() as u64))
}

fn open_object<E: StoreDiagnostics + 'static>(
    root: &ManagedDirectory,
    diagnostics: &Arc<E>,
    subject: ResourceSubject,
    generation: wire::Revision,
    expected_marker: wire::ArtifactRef,
    call: CallContext,
    operation_id: Option<OperationId>,
) -> Result<ObjectReader<E>, PortError> {
    let phase = if operation_id.is_some() {
        Phase::Materialization
    } else {
        Phase::Observation
    };
    let fail = |source| {
        report(
            &**diagnostics,
            source,
            StoreDiagnosticScope::FixedBytes,
            phase,
            operation_id.as_ref(),
            Some(&subject),
            &call,
        )
    };
    if expected_marker.kind != "migra.materialization_marker"
        || expected_marker.format_revision != 1
    {
        return Err(fail(semantic(V::UnsupportedMarker)));
    }
    let name = subject_name(&subject).map_err(|code| fail(semantic(code)))?;
    let directory = root
        .open_directory(relative(&name), &native(&call, operation_id.as_ref()))
        .map_err(|error| fail(StoreFailureSource::Native(error)))?;
    let marker_file = directory
        .read(ReadOpen {
            relative: relative("marker.json"),
            expected_identity: None,
            max_bytes: MARKER_LIMIT,
            ctx: native(&call, operation_id.as_ref()),
        })
        .map_err(|error| fail(StoreFailureSource::Native(error)))?;
    let (marker, marker_length) = checked_marker(
        &marker_file,
        &subject,
        &generation,
        &expected_marker,
        root.profile_id(),
        &fail,
    )?;
    let length = marker
        .content
        .byte_length
        .0
        .parse::<u64>()
        .map_err(|_| fail(semantic(V::InvalidDescriptor)))?;
    let mut data_context = native(&call, operation_id.as_ref());
    data_context.max_read_bytes = data_context.max_read_bytes.saturating_sub(marker_length);
    if length
        .checked_mul(2)
        .is_none_or(|n| n.max(1) > data_context.max_read_bytes)
    {
        return Err(fail(semantic(V::BudgetExceeded)));
    }
    let file = directory
        .read(ReadOpen {
            relative: relative("payload"),
            expected_identity: None,
            max_bytes: length.max(1),
            ctx: data_context,
        })
        .map_err(|error| {
            if error.code == PlatformErrorCode::BudgetExceeded {
                fail(semantic(V::LengthOutsideDescriptor { expected: length }))
            } else {
                fail(StoreFailureSource::Native(error))
            }
        })?;
    let observed_length = file
        .observe()
        .map_err(|error| fail(StoreFailureSource::Native(error)))?
        .byte_length;
    if observed_length != length {
        return Err(fail(semantic(V::LengthMismatch {
            expected: length,
            observed: observed_length,
        })));
    }
    if digest_text(
        &file
            .digest()
            .map_err(|error| fail(StoreFailureSource::Native(error)))?,
    ) != marker.content.digest.0
    {
        return Err(fail(semantic(V::DigestMismatch)));
    }
    Ok(ObjectReader {
        file,
        marker_file,
        marker,
        operation_id,
        subject,
        call,
        diagnostics: Arc::clone(diagnostics),
    })
}

impl<E: StoreDiagnostics + 'static> PendingObject<E> {
    pub fn marker_ref(&self) -> &wire::ArtifactRef {
        &self.marker_ref
    }
    pub fn accepted_length(&self) -> u64 {
        self.accepted
    }

    pub fn append(&mut self, offset: u64, bytes: &[u8]) -> Result<u64, PortError> {
        let fail = |source| {
            report(
                &*self.diagnostics,
                source,
                StoreDiagnosticScope::UploadInput,
                Phase::Materialization,
                Some(&self.operation_id),
                Some(&self.marker.subject),
                &self.call,
            )
        };
        if self.poisoned {
            return Err(fail(semantic(V::UploadPoisoned)));
        }
        let length = self
            .marker
            .content
            .byte_length
            .0
            .parse::<u64>()
            .map_err(|_| fail(semantic(V::InvalidDescriptor)))?;
        if bytes.is_empty()
            || offset
                .checked_add(bytes.len() as u64)
                .is_none_or(|end| end > length)
        {
            return Err(fail(semantic(V::InvalidChunkRange)));
        }
        if offset < self.accepted {
            if self.chunks.get(&offset) != Some(&(bytes.len() as u64)) {
                return Err(fail(semantic(V::InvalidChunkRange)));
            }
            let mut compared = 0;
            while compared < bytes.len() {
                let chunk = self
                    .stage
                    .read_registered(
                        &relative("payload"),
                        NativeReadRange {
                            offset: offset + compared as u64,
                            max_bytes: (bytes.len() - compared) as u64,
                        },
                    )
                    .map_err(|error| fail(StoreFailureSource::Native(error)))?;
                if chunk.bytes.is_empty()
                    || bytes[compared..compared + chunk.bytes.len()] != chunk.bytes
                {
                    return Err(fail(semantic(V::ReplayBytesDiffer)));
                }
                compared += chunk.bytes.len();
            }
            return Ok(self.accepted);
        }
        if offset != self.accepted {
            return Err(fail(semantic(V::InvalidOffset {
                expected: self.accepted,
                received: offset,
            })));
        }
        if self.chunks.len() as u64 >= limit(&self.call, "store.chunks") {
            return Err(fail(semantic(V::BudgetExceeded)));
        }
        match self.stage.append(&relative("payload"), offset, bytes) {
            Ok(count) => {
                self.accepted += count;
                self.chunks.insert(offset, count);
                Ok(self.accepted)
            }
            Err(error) => {
                self.poisoned = true;
                Err(fail(StoreFailureSource::Native(error)))
            }
        }
    }

    pub fn finish(mut self) -> ObjectPublication {
        let fail = |source| {
            report(
                &*self.diagnostics,
                source,
                StoreDiagnosticScope::Publication,
                Phase::Materialization,
                Some(&self.operation_id),
                Some(&self.marker.subject),
                &self.call,
            )
        };
        if self.poisoned {
            return ObjectPublication::Rejected {
                error: fail(semantic(V::UploadPoisoned)),
            };
        }
        let expected_length = match self.marker.content.byte_length.0.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                return ObjectPublication::Rejected {
                    error: fail(semantic(V::InvalidDescriptor)),
                };
            }
        };
        if expected_length != self.accepted {
            return ObjectPublication::Rejected {
                error: fail(semantic(V::LengthMismatch {
                    expected: expected_length,
                    observed: self.accepted,
                })),
            };
        }
        let expected_marker = match marker_document(&self.marker) {
            Ok((bytes, _)) => codec::sha256(&bytes),
            Err(reason) => {
                return ObjectPublication::Rejected {
                    error: fail(semantic(reason)),
                };
            }
        };
        match self.stage.digest_registered(&relative("marker.json")) {
            Ok(actual) if digest_text(&actual) == expected_marker.0 => {}
            Ok(_) => {
                return ObjectPublication::Rejected {
                    error: fail(semantic(V::DigestMismatch)),
                };
            }
            Err(error) => {
                return ObjectPublication::Rejected {
                    error: fail(StoreFailureSource::Native(error)),
                };
            }
        }
        let digest = match self.stage.digest_registered(&relative("payload")) {
            Ok(v) => v,
            Err(error) => {
                return ObjectPublication::Rejected {
                    error: fail(StoreFailureSource::Native(error)),
                };
            }
        };
        if digest_text(&digest) != self.marker.content.digest.0 {
            return ObjectPublication::Rejected {
                error: fail(semantic(V::DigestMismatch)),
            };
        }
        if let Err(error) = self.stage.sync() {
            return ObjectPublication::Rejected {
                error: fail(StoreFailureSource::Native(error)),
            };
        }
        let name = match subject_name(&self.marker.subject) {
            Ok(v) => v,
            Err(code) => {
                return ObjectPublication::Rejected {
                    error: fail(semantic(code)),
                };
            }
        };
        let remaining_read_bytes = self.stage.remaining_read_bytes();
        match self.root.publish_directory(self.stage, relative(&name)) {
            FsMutation::Applied { durability, .. } => ObjectPublication::Published {
                object: PhysicalObject {
                    marker: self.marker,
                    marker_ref: self.marker_ref,
                    durability,
                    _guard: self.guard,
                },
            },
            FsMutation::Rejected { error } if error.code == PlatformErrorCode::AlreadyExists => {
                let mut verification_call = self.call;
                for (key, value) in &mut verification_call.budget.limits {
                    if key.as_str() == "store.read_bytes" {
                        *value = remaining_read_bytes;
                    }
                }
                let reader = open_object(
                    &self.root,
                    &self.diagnostics,
                    self.marker.subject.clone(),
                    self.marker.materialization_generation.clone(),
                    self.marker_ref.clone(),
                    verification_call,
                    Some(self.operation_id.clone()),
                );
                match reader {
                    Ok(_) => ObjectPublication::Existing {
                        object: PhysicalObject {
                            marker: self.marker,
                            marker_ref: self.marker_ref,
                            durability: NativeDurability::Unknown {
                                profile_id: self.root.profile_id().as_bytes().to_vec(),
                                phase: PlatformPhase::NameChanged,
                            },
                            _guard: self.guard,
                        },
                    },
                    Err(error) => ObjectPublication::Rejected { error },
                }
            }
            FsMutation::Rejected { error } => ObjectPublication::Rejected {
                error: fail(StoreFailureSource::Native(error)),
            },
            _ => ObjectPublication::Unknown {
                operation_id: self.operation_id,
                marker_ref: self.marker_ref,
            },
        }
    }
}

impl<E: StoreDiagnostics + 'static> ArtifactReader for ObjectReader<E> {
    fn read(&mut self, range: ReadRange) -> PortFuture<'_, Result<ReadChunk, PortError>> {
        Box::pin(async move {
            self.file
                .read_chunk(NativeReadRange {
                    offset: range.offset,
                    max_bytes: range.max_bytes,
                })
                .map(|chunk| ReadChunk {
                    offset: chunk.offset,
                    bytes: chunk.bytes,
                    end: chunk.end,
                })
                .map_err(|error| {
                    report(
                        &*self.diagnostics,
                        StoreFailureSource::Native(error),
                        StoreDiagnosticScope::FixedBytes,
                        if self.operation_id.is_some() {
                            Phase::Materialization
                        } else {
                            Phase::Observation
                        },
                        self.operation_id.as_ref(),
                        Some(&self.subject),
                        &self.call,
                    )
                })
        })
    }
    fn close(self: Box<Self>) -> PortFuture<'static, Result<(), PortError>> {
        Box::pin(async move {
            drop(self);
            Ok(())
        })
    }
}
