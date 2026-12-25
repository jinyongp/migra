//! Native physical-byte integration. Typechecked during implementation; run in
//! the final group. The diagnostic spy does not attest public error publication.
#![cfg(target_os = "linux")]
use migra_app::{
    foundation::{CallContext, PortError},
    storage::{ArtifactReader, ReadRange},
};
use migra_contracts::{
    self as wire, codec,
    storage::{MaterializationMarker, MaterializationMarkerKind, ResourceSubject},
};
use migra_core::{Budget, ErrorCode, Phase, Retry, ScalarSemantics, StandardScalars};
use migra_platform::{
    NativeDurability, NativeOperationId, NativePath, PlatformContext, RootMode, RootOpen,
    unix::{Directory, catalog::ManagedDirectory},
};
use migra_store::errors::ObjectValidationError;
use migra_store::{diagnostics::*, objects::*};
use std::{
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    path::PathBuf,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

struct Diagnostics {
    validation: Mutex<Vec<ObjectValidationError>>,
}

#[test]
fn removal_checks_original_marker_and_keeps_writer_through_resolution() {
    let fixture = Fixture::new();
    let payload = vec![0x61; 2 * 1024 * 1024];
    let object = publish(&fixture, &payload, "generation-1", "publish-removal");
    let marker = object.marker.clone();
    let reference = object.marker_ref.clone();
    drop(object);
    let mut bounded = call();
    for (name, value) in &mut bounded.budget.limits {
        if name.as_str() == "store.read_bytes" {
            *value = 65536;
        }
    }
    let prepare = || {
        fixture.bytes.prepare_remove(
            marker.subject.clone(),
            marker.materialization_generation.clone(),
            reference.clone(),
            operation("remove-original"),
            bounded.clone(),
        )
    };
    let prepared = prepare().unwrap();
    assert!(!prepared.was_missing());
    assert!(prepare().is_err());
    let completion = prepared.remove();
    assert!(matches!(
        completion.status(),
        ObjectRemovalStatus::Completed {
            outcome: migra_platform::FsMutation::Applied {
                durability: NativeDurability::Confirmed { .. },
                ..
            }
        }
    ));
    assert!(prepare().is_err());
    drop(completion);
    let missing = prepare().unwrap();
    assert!(missing.was_missing());
    let completion = missing.remove();
    assert!(matches!(
        completion.status(),
        ObjectRemovalStatus::Missing {
            durability: NativeDurability::Confirmed { .. }
        }
    ));
    assert!(prepare().is_err());
    drop(completion);
    assert!(prepare().unwrap().was_missing());
}

#[test]
fn removal_preserves_wrong_generation_markerless_payload_and_length_mismatch() {
    let fixture = Fixture::new();
    let object = publish(&fixture, b"abcd", "generation-1", "publish-removal");
    let marker = object.marker.clone();
    let reference = object.marker_ref.clone();
    drop(object);
    assert!(
        fixture
            .bytes
            .prepare_remove(
                marker.subject.clone(),
                wire::Revision("generation-2".into()),
                reference.clone(),
                operation("wrong-generation"),
                call(),
            )
            .is_err()
    );
    assert!(matches!(
        fixture.diagnostics.validation.lock().unwrap().last(),
        Some(ObjectValidationError::GenerationMismatch { .. })
    ));
    let path = fixture.payload_path();
    assert_eq!(std::fs::read(&path).unwrap(), b"abcd");
    std::fs::write(&path, b"extra bytes").unwrap();
    assert!(
        fixture
            .bytes
            .prepare_remove(
                marker.subject.clone(),
                marker.materialization_generation.clone(),
                reference.clone(),
                operation("wrong-length"),
                call(),
            )
            .is_err()
    );
    assert!(matches!(
        fixture.diagnostics.validation.lock().unwrap().last(),
        Some(ObjectValidationError::LengthMismatch {
            expected: 4,
            observed: 11
        })
    ));
    std::fs::remove_file(path.parent().unwrap().join("marker.json")).unwrap();
    assert!(
        fixture
            .bytes
            .prepare_remove(
                marker.subject,
                marker.materialization_generation,
                reference,
                operation("missing-marker"),
                call(),
            )
            .is_err()
    );
    assert_eq!(
        fixture.diagnostics.validation.lock().unwrap().last(),
        Some(&ObjectValidationError::MarkerMismatch)
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"extra bytes");
}

#[test]
fn original_partial_removal_requires_a_matching_remaining_marker() {
    let fixture = Fixture::new();
    let object = publish(&fixture, b"abcd", "generation-1", "publish-removal");
    let marker = object.marker.clone();
    let mut reference = object.marker_ref.clone();
    drop(object);
    let path = fixture.payload_path();
    std::fs::remove_file(&path).unwrap();
    reference.digest = codec::sha256(b"foreign-marker");
    assert!(
        fixture
            .bytes
            .prepare_remove(
                marker.subject.clone(),
                marker.materialization_generation.clone(),
                reference,
                operation("wrong-marker"),
                call(),
            )
            .is_err()
    );
    let reference = {
        let bytes = std::fs::read(path.parent().unwrap().join("marker.json")).unwrap();
        let value = codec::parse_json(
            &bytes,
            &wire::commands::CodecLimits {
                max_bytes: wire::UInt64Decimal("65536".into()),
                max_depth: 32,
                max_items: wire::UInt64Decimal("1024".into()),
            },
        )
        .unwrap();
        let canonical =
            codec::canonical_json("migra/materialization_marker/1/jcs-rfc8785-v1", &value).unwrap();
        wire::ArtifactRef {
            kind: "migra.materialization_marker".into(),
            format_revision: 1,
            digest: canonical.digest,
            byte_length: wire::UInt64Decimal(canonical.bytes.len().to_string()),
        }
    };
    let completion = fixture
        .bytes
        .prepare_remove(
            marker.subject,
            marker.materialization_generation,
            reference,
            operation("original-partial"),
            call(),
        )
        .unwrap()
        .remove();
    assert!(matches!(
        completion.status(),
        ObjectRemovalStatus::Completed {
            outcome: migra_platform::FsMutation::Applied { .. }
        }
    ));
    assert!(!path.parent().unwrap().exists());
}
impl StoreDiagnostics for Diagnostics {
    fn export(
        &self,
        _: &PortError,
        _: &CallContext,
    ) -> Result<wire::foundation::PortErrorDto, PortError> {
        panic!("physical-byte fixtures do not persist diagnostics")
    }
    fn issue(&self, request: StoreDiagnosticRequest) -> PortError {
        let code = match request.source {
            StoreFailureSource::Validation(violation) => {
                self.validation.lock().unwrap().push(violation.clone());
                match violation {
                    ObjectValidationError::BudgetExceeded => ErrorCode::BudgetExceeded,
                    ObjectValidationError::DigestMismatch
                    | ObjectValidationError::SubjectMismatch
                    | ObjectValidationError::MarkerMismatch
                    | ObjectValidationError::GenerationMismatch { .. }
                    | ObjectValidationError::LengthMismatch { .. }
                    | ObjectValidationError::LengthOutsideDescriptor { .. }
                    | ObjectValidationError::ReplayBytesDiffer => ErrorCode::IntegrityFailed,
                    _ => ErrorCode::InvalidInput,
                }
            }
            StoreFailureSource::Native(_) => ErrorCode::Unavailable,
            StoreFailureSource::Catalog(_) => ErrorCode::Internal,
            StoreFailureSource::SourceValidation(_) => ErrorCode::Internal,
        };
        PortError {
            code,
            diagnostics: vec![],
            retry: Retry::Never,
            phase: request.phase,
        }
    }
}
struct Fixture {
    path: PathBuf,
    bytes: ObjectBytes<Diagnostics>,
    profile: String,
    diagnostics: Arc<Diagnostics>,
}
impl Fixture {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "migra-object-{}-{}-{}",
            std::process::id(),
            migra_platform::unix::monotonic_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let setup = || PlatformContext {
            operation_id: NativeOperationId(b"fixture".to_vec()),
            deadline_monotonic_ns: None,
            max_read_bytes: 8 * 1024 * 1024,
            max_write_bytes: 8 * 1024 * 1024,
            max_entries: 64,
            max_processes: 0,
        };
        let directory = Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: path.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadWrite,
            ctx: setup(),
        })
        .unwrap_or_else(|_| panic!("open fixture"));
        let root = ManagedDirectory::admit(directory, &setup())
            .unwrap_or_else(|_| panic!("supported local native filesystem required"));
        let profile = root.profile_id().into();
        let diagnostics = Arc::new(Diagnostics {
            validation: Mutex::new(vec![]),
        });
        Self {
            path,
            bytes: ObjectBytes::new(root, Arc::clone(&diagnostics)),
            profile,
            diagnostics,
        }
    }
    fn marker(&self, payload: &[u8], generation: &str) -> MaterializationMarker {
        let blob = wire::BlobRef {
            digest: codec::sha256(payload),
            byte_length: wire::UInt64Decimal(payload.len().to_string()),
        };
        MaterializationMarker {
            kind: MaterializationMarkerKind::MaterializationMarker,
            format_version: 1,
            subject: ResourceSubject::Blob { blob: blob.clone() },
            materialization_generation: wire::Revision(generation.into()),
            content: blob,
            fs_profile: wire::OpaqueId(self.profile.clone()),
        }
    }
    fn payload_path(&self) -> PathBuf {
        self.directory(b"object-").join("payload")
    }
    fn stage_path(&self) -> PathBuf {
        self.directory(b".migra-owned-tree-")
    }
    fn directory(&self, prefix: &[u8]) -> PathBuf {
        std::fs::read_dir(&self.path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|path| path.is_dir() && path.file_name().unwrap().as_bytes().starts_with(prefix))
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
fn operation(id: &str) -> migra_core::OperationId {
    StandardScalars.identity(id.into()).unwrap()
}
fn call() -> CallContext {
    let limits = [
        ("store.read_bytes", 8 * 1024 * 1024),
        ("store.write_bytes", 8 * 1024 * 1024),
        ("store.entries", 64),
        ("store.chunks", 64),
    ]
    .into_iter()
    .map(|(name, value)| (StandardScalars.name(name.into()).unwrap(), value))
    .collect();
    CallContext {
        correlation_id: StandardScalars
            .identity("fixture-invocation".into())
            .unwrap(),
        deadline: None,
        budget: Budget { limits },
    }
}
fn publish(fixture: &Fixture, payload: &[u8], generation: &str, id: &str) -> PhysicalObject {
    let mut pending = fixture
        .bytes
        .begin(fixture.marker(payload, generation), operation(id), call())
        .unwrap();
    if !payload.is_empty() {
        pending.append(0, payload).unwrap();
    }
    match pending.finish() {
        ObjectPublication::Published { object } => object,
        _ => panic!("physical publication"),
    }
}
fn read(
    reader: &mut ObjectReader<Diagnostics>,
) -> Result<migra_app::storage::ReadChunk, PortError> {
    let mut future = reader.read(ReadRange {
        offset: 0,
        max_bytes: 100,
    });
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("native local fixture unexpectedly yielded"),
    }
}

#[test]
fn exact_chunks_replay_without_rewriting_and_guard_outlives_publication() {
    let fixture = Fixture::new();
    let marker = fixture.marker(b"abcd", "generation-1");
    let mut pending = fixture
        .bytes
        .begin(marker.clone(), operation("original"), call())
        .unwrap();
    assert_eq!(pending.append(0, b"ab").unwrap(), 2);
    assert_eq!(pending.append(0, b"ab").unwrap(), 2);
    assert!(pending.append(0, b"a").is_err());
    assert_eq!(
        fixture.diagnostics.validation.lock().unwrap().last(),
        Some(&ObjectValidationError::InvalidChunkRange)
    );
    assert!(pending.append(1, b"b").is_err());
    assert_eq!(
        fixture.diagnostics.validation.lock().unwrap().last(),
        Some(&ObjectValidationError::InvalidChunkRange)
    );
    assert!(pending.append(0, b"zz").is_err());
    assert_eq!(
        fixture.diagnostics.validation.lock().unwrap().last(),
        Some(&ObjectValidationError::ReplayBytesDiffer)
    );
    assert!(pending.append(3, b"d").is_err());
    assert_eq!(
        fixture.diagnostics.validation.lock().unwrap().last(),
        Some(&ObjectValidationError::InvalidOffset {
            expected: 2,
            received: 3
        })
    );
    assert_eq!(pending.append(2, b"cd").unwrap(), 4);
    let ObjectPublication::Published { object } = pending.finish() else {
        panic!("publish");
    };
    assert!(matches!(
        object.durability,
        NativeDurability::Confirmed { .. }
    ));
    assert!(
        fixture
            .bytes
            .begin(marker.clone(), operation("concurrent"), call())
            .is_err()
    );
    let digested = |domain| wire::ArtifactRef {
        digest: codec::canonical_json(domain, &serde_json::to_value(&marker).unwrap())
            .unwrap()
            .digest,
        ..object.marker_ref.clone()
    };
    let open = |evidence| {
        fixture.bytes.open(
            marker.subject.clone(),
            marker.materialization_generation.clone(),
            evidence,
            call(),
        )
    };
    // The second digest is the one that installers up to 0.4.0 recorded.
    for evidence in [
        object.marker_ref.clone(),
        digested("migra.materialization_marker/1/jcs-rfc8785-v1"),
    ] {
        let mut reader = open(evidence).unwrap();
        assert_eq!(read(&mut reader).unwrap().bytes, b"abcd");
    }
    assert!(open(digested("migra/another/1/jcs-rfc8785-v1")).is_err());
}

#[test]
fn an_attempt_stopped_while_it_set_its_stage_up_continues() {
    let steps: [fn(&std::path::Path); 5] = [
        |stage| {
            std::fs::remove_file(stage.join("payload")).unwrap();
            std::fs::remove_file(stage.join("marker.json")).unwrap();
        },
        |stage| std::fs::remove_file(stage.join("marker.json")).unwrap(),
        |stage| std::fs::write(stage.join("marker.json"), b"").unwrap(),
        |stage| {
            let marker = std::fs::read(stage.join("marker.json")).unwrap();
            std::fs::write(stage.join("marker.json"), &marker[..10]).unwrap();
        },
        |_| {},
    ];
    for stop in steps {
        let fixture = Fixture::new();
        let marker = fixture.marker(b"abcd", "generation-1");
        let begin = || {
            fixture
                .bytes
                .begin(marker.clone(), operation("original"), call())
        };
        drop(begin().unwrap());
        stop(&fixture.stage_path());
        let mut pending = begin().unwrap();
        assert_eq!(pending.append(0, b"abcd").unwrap(), 4);
        assert!(matches!(
            pending.finish(),
            ObjectPublication::Published { .. }
        ));
    }
    let fixture = Fixture::new();
    let marker = fixture.marker(b"abcd", "generation-1");
    let begin = || {
        fixture
            .bytes
            .begin(marker.clone(), operation("original"), call())
    };
    drop(begin().unwrap());
    std::fs::write(fixture.stage_path().join("marker.json"), b"other").unwrap();
    assert!(begin().is_err());
}

#[test]
fn wrong_digest_never_publishes_a_final_object_name() {
    let fixture = Fixture::new();
    let mut pending = fixture
        .bytes
        .begin(
            fixture.marker(b"abcd", "generation-1"),
            operation("wrong-bytes"),
            call(),
        )
        .unwrap();
    pending.append(0, b"wxyz").unwrap();
    assert!(matches!(
        pending.finish(),
        ObjectPublication::Rejected {
            error: PortError {
                code: ErrorCode::IntegrityFailed,
                phase: Phase::Materialization,
                ..
            }
        }
    ));
    assert!(!std::fs::read_dir(&fixture.path).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .as_bytes()
            .starts_with(b"object-")
    }));
}

#[test]
fn stale_generation_cannot_adopt_or_replace_an_existing_object() {
    let fixture = Fixture::new();
    let original = publish(&fixture, b"abcd", "generation-1", "first");
    let marker_ref = original.marker_ref.clone();
    drop(original);
    let marker = fixture.marker(b"abcd", "generation-2");
    assert!(
        fixture
            .bytes
            .open(
                marker.subject.clone(),
                marker.materialization_generation.clone(),
                marker_ref,
                call()
            )
            .is_err()
    );
    assert_eq!(
        fixture.diagnostics.validation.lock().unwrap().last(),
        Some(&ObjectValidationError::GenerationMismatch {
            expected: wire::Revision("generation-2".into()),
            observed: wire::Revision("generation-1".into())
        })
    );
    let mut pending = fixture
        .bytes
        .begin(marker, operation("stale"), call())
        .unwrap();
    pending.append(0, b"abcd").unwrap();
    assert!(matches!(
        pending.finish(),
        ObjectPublication::Rejected { .. }
    ));
    assert_eq!(std::fs::read(fixture.payload_path()).unwrap(), b"abcd");
}

#[test]
fn changed_bytes_after_reader_admission_are_not_returned() {
    let fixture = Fixture::new();
    let object = publish(&fixture, b"abcd", "generation-1", "first");
    let marker = fixture.marker(b"abcd", "generation-1");
    let mut reader = fixture
        .bytes
        .open(
            marker.subject,
            marker.materialization_generation,
            object.marker_ref,
            call(),
        )
        .unwrap();
    std::fs::write(fixture.payload_path(), b"evil").unwrap();
    assert!(read(&mut reader).is_err());
}

#[test]
fn empty_blob_still_validates_its_digest_marker_and_generation() {
    let fixture = Fixture::new();
    let object = publish(&fixture, b"", "empty-generation", "empty");
    let marker = fixture.marker(b"", "empty-generation");
    let mut reader = fixture
        .bytes
        .open(
            marker.subject,
            marker.materialization_generation,
            object.marker_ref,
            call(),
        )
        .unwrap();
    let chunk = read(&mut reader).unwrap();
    assert!(chunk.end && chunk.bytes.is_empty());
}

#[test]
fn original_bytes_can_be_resynced_without_rerunning_the_producer() {
    let fixture = Fixture::new();
    let object = publish(&fixture, b"abcd", "generation-1", "original");
    let marker_ref = object.marker_ref.clone();
    drop(object);
    let marker = fixture.marker(b"abcd", "generation-1");
    let recovered = fixture
        .bytes
        .resync_existing(
            marker.subject,
            marker.materialization_generation,
            marker_ref,
            operation("original"),
            call(),
        )
        .unwrap();
    assert!(matches!(
        recovered.durability,
        NativeDurability::Confirmed { .. }
    ));
    assert_eq!(std::fs::read(fixture.payload_path()).unwrap(), b"abcd");
}
