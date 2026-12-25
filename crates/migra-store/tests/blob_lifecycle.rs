//! Actual native/catalog/blob integration. Compile during implementation; run
//! only in the final group. Diagnostic spies do not attest public diagnostics.
#![cfg(target_os = "linux")]
use migra_app::{
    foundation::*,
    storage::{
        ArtifactPublishRequest, ArtifactReadRequest, ArtifactStorePort, BlobReadRequest,
        BlobUpload, ReadRange, StoreOperationObservation, UploadBegin, UploadChunk,
    },
};
use migra_catalog::{
    sqlite::{ENGINE_SOURCE_ID, ENGINE_VERSION, SqliteView, native::SqliteCatalog},
    *,
};
use migra_contracts::{self as wire, codec, storage::*};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use migra_platform::{
    unix::{self, Directory, catalog::ManagedDirectory},
    *,
};
use migra_store::{
    admission::ProtocolArtifactAdmission, artifacts::LocalArtifacts, blobs::LocalBlobs,
    catalog::CatalogSession, closure, coordinator::StoreCoordinator, diagnostics::*,
    objects::ObjectBytes,
};
use std::{
    future::Future,
    os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
    path::{Path, PathBuf},
    sync::Arc,
    task::{Context, Poll, Waker},
};

struct Diagnostics;

#[path = "blob_lifecycle/initialization_files.rs"]
mod initialization_files;

#[path = "blob_lifecycle/native_catalog_composition.rs"]
mod native_catalog_composition;

#[path = "blob_lifecycle/management_preparation.rs"]
mod management_preparation;

#[test]
fn initialization_slot_selects_one_original_mapping_and_survives_owner_recomposition() {
    use migra_store::initialization::{
        InitializationJournal, InitializationReservationObservation as Observation,
        InitializationReservationOutcome as Outcome,
    };
    let fixture = Fixture::new();
    let source = migra_platform::unix::source::SourceDirectory::admit(
        Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: fixture.path.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadOnly,
            ctx: native_context(),
        })
        .unwrap_or_else(|_| panic!("open source")),
        &native_context(),
    )
    .unwrap_or_else(|_| panic!("observe source identity"));
    let source_root = wire::OpaqueId(
        source
            .root_identity()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    );
    let bytes = codec::canonical_json(
        "migra/data/1/jcs-rfc8785-v1",
        &serde_json::json!({"profile":"native-init-journal-fixture"}),
    )
    .unwrap();
    let profile = wire::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: bytes.digest,
        byte_length: wire::UInt64Decimal(bytes.bytes.len().to_string()),
    };
    let runtime = Arc::new(StoreCoordinator::new(
        fixture.session.clone(),
        Arc::new(Diagnostics),
        wire::raw_core::artifact(&profile).unwrap(),
    ));
    let journal =
        Arc::new(InitializationJournal::new(runtime.clone(), source_root.clone()).unwrap());
    assert!(matches!(
        journal.observe(&call()).unwrap(),
        Observation::NotRecorded
    ));
    let proposed = ProjectInitializationReservation {
        request_id: wire::OpaqueId("original-init-request".into()),
        intent_digest: codec::sha256(b"complete-fixed-original-init-intent"),
        operation_id: wire::OpaqueId("candidate-operation-a".into()),
        project_id: wire::OpaqueId("candidate-project-a".into()),
        source_root: source_root.clone(),
        host_authority: profile.clone(),
        template_profile: profile,
        requested_project_id: None,
        name: Some("custom/고객 A".into()),
    };
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|index| {
            let journal = journal.clone();
            let barrier = barrier.clone();
            let mut next = proposed.clone();
            next.project_id = wire::OpaqueId(format!("candidate-project-{index}"));
            next.operation_id = wire::OpaqueId(format!("candidate-operation-{index}"));
            std::thread::spawn(move || {
                barrier.wait();
                journal.reserve(next, &call()).unwrap()
            })
        })
        .collect();
    let mut selected = None;
    let mut submitted = 0;
    for handle in handles {
        let (original, revision) = match handle.join().unwrap() {
            Outcome::Submitted(
                MutationOutcome::Committed { value, revision }
                | MutationOutcome::Unchanged { value, revision },
            ) => {
                submitted += 1;
                (value, revision)
            }
            Outcome::Original(Observation::Reserved { original, revision }) => {
                (*original, revision)
            }
            _ => panic!("original reservation or selected original expected"),
        };
        if let Some((expected, expected_revision)) = &selected {
            assert_eq!(&original, expected);
            assert_eq!(&revision, expected_revision);
        } else {
            selected = Some((original, revision));
        }
    }
    assert_eq!(submitted, 1);
    drop(journal);
    let reopened = InitializationJournal::new(runtime, source_root).unwrap();
    let (original, revision) = selected.unwrap();
    assert!(
        matches!(reopened.observe(&call()).unwrap(),Observation::Reserved{original:observed,revision:observed_revision} if *observed==original && observed_revision==revision)
    );
    let mut different = proposed;
    different.request_id = wire::OpaqueId("different-request".into());
    assert!(
        matches!(reopened.reserve(different,&call()).unwrap(),Outcome::Conflict{original:observed,revision:observed_revision} if *observed==original && observed_revision==revision)
    );
}

#[test]
fn ordinary_prune_rechecks_after_evidence_and_replays_without_deleting_new_bytes() {
    use migra_app::storage::{PruneApply, PrunePort, PrunePrepare};
    use migra_store::{prune::LocalPrune, retention::RetentionLimits};
    let fixture = Fixture::new();
    let bytes = b"original cleanup bytes";
    let mut upload = fixture.begin("prune-input", bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: bytes.to_vec(),
    }))
    .unwrap();
    let (publication, _) = finish(upload);
    let subject = ResourceSubject::Blob {
        blob: publication.blob.clone(),
    };
    let read_resource = || {
        let mut rows = fixture
            .session
            .read(
                vec![CatalogKey::Resource {
                    subject: subject.clone(),
                }],
                None,
                catalog_context("prune-read"),
            )
            .unwrap()
            .records;
        let CatalogBody::Resource { value } = rows.pop().unwrap().body else {
            panic!("resource");
        };
        value
    };
    let resource = read_resource();
    let candidate = PruneCandidate {
        subject: subject.clone(),
        expected_resource_revision: resource.revision.clone(),
    };
    let registry = wire::registry::BuiltinRegistry::load(|failure| wire::commands::CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let codec = wire::protocol::ProtocolCodec::new(&registry);
    let artifacts = Arc::new(LocalArtifacts::new(
        fixture.blobs.clone(),
        ProtocolArtifactAdmission {
            codec: &codec,
            errors: |_: wire::commands::CodecError| PortError {
                code: core::ErrorCode::IntegrityFailed,
                diagnostics: vec![],
                retry: core::Retry::Never,
                phase: core::Phase::BeforeDispatch,
            },
        },
    ));
    let prune = LocalPrune::new(
        artifacts,
        RetentionLimits {
            page_size: 32,
            max_pages: 32,
            max_records: 256,
            max_bytes: 4 * 1024 * 1024,
            max_edges: 10000,
        },
    );
    let prepare = || PrunePrepare {
        operation_id: operation("prepare-prune"),
        candidates: vec![candidate.clone()],
        ctx: call(),
    };
    assert!(
        matches!(ready(prune.prepare(prepare())), Ok(PruneDecision::Blocked { pins, .. })
        if pins == vec![publication.publication_pin.as_ref().unwrap().id.clone()])
    );
    let pin = publication.publication_pin.as_ref().unwrap();
    assert!(matches!(
        fixture.session.execute(
            operation("release-prune-input"),
            migra_store::catalog::CatalogChanges {
                pins: vec![PinCommand::Transition {
                    request: PinTransitionRequestBody {
                        operation_id: wire::OpaqueId("release-prune-input".into()),
                        pin_id: pin.id.clone(),
                        expected: pin.revision.clone(),
                        next: PinState::Released {
                            release_evidence: resource.materialization_evidence.clone()
                        },
                        evidence_refs: resource.materialization_evidence,
                    }
                }],
                ..Default::default()
            },
            &call()
        ),
        CatalogCommitOutcome::Committed { .. }
    ));
    let PruneDecision::Eligible { proposal } = ready(prune.prepare(prepare())).unwrap() else {
        panic!("eligible after release");
    };
    let unissued = ready(prune.issued(operation("unknown-prune-plan"), call())).unwrap();
    assert_eq!(unissued, None);
    let issued = ready(prune.issued(operation(&proposal.id.0), call())).unwrap();
    assert_eq!(issued.as_ref(), Some(&proposal));
    // Own evidence publication already changed the generation. The returned
    // proposal must bind the actual post-publication generation.
    assert_eq!(
        fixture
            .session
            .read(vec![], None, catalog_context("check-prune-generation"))
            .unwrap()
            .generation,
        proposal.catalog_generation
    );
    let apply = || PruneApply {
        operation_id: operation("apply-prune"),
        proposal: proposal.clone(),
        expected: StandardScalars
            .revision(proposal.catalog_generation.0.clone())
            .unwrap(),
        ctx: call(),
    };
    let result = match ready(prune.apply(apply())) {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("prune outcome: {outcome:?}"),
    };
    assert!(
        matches!(result.items.as_slice(), [PruneItemResult::Deleted { subject: observed, evidence }]
        if observed == &subject && evidence.len() == 1)
    );
    assert!(matches!(
        read_resource().state,
        ResourceState::Deleted { .. }
    ));
    let observed = ready(prune.reconcile(
        StandardScalars.identity(proposal.id.0.clone()).unwrap(),
        call(),
    ))
    .unwrap();
    assert_eq!(observed.items, result.items);
    let mut republish = fixture.begin("new-generation-after-prune", bytes);
    ready(republish.append(UploadChunk {
        offset: 0,
        bytes: bytes.to_vec(),
    }))
    .unwrap();
    finish(republish);
    let new_resource = read_resource();
    assert_ne!(
        new_resource.materialization_generation,
        resource.materialization_generation
    );
    assert!(
        matches!(ready(prune.apply(apply())), MutationOutcome::Unchanged { value, .. } if value == result)
    );
    assert_eq!(
        ready(prune.issued(operation(&proposal.id.0), call())).unwrap(),
        Some(proposal.clone())
    );
    assert!(
        matches!(ready(prune.prepare(prepare())), Ok(PruneDecision::Eligible { proposal: original })
        if original == proposal)
    );
    let mut reader = ready(fixture.blobs.open_blob(BlobReadRequest {
        blob: blob(bytes),
        ctx: call(),
    }))
    .unwrap();
    assert_eq!(
        ready(reader.read(ReadRange {
            offset: 0,
            max_bytes: 1024
        }))
        .unwrap()
        .bytes,
        bytes
    );
    ready(reader.close()).unwrap();
    // Even an edited request under the old operation cannot touch this new generation.
    let mut edited = apply();
    edited.proposal.scope_digest = codec::sha256(b"changed-scope");
    assert!(matches!(
        ready(prune.apply(edited)),
        MutationOutcome::Rejected {
            error: PortError {
                code: core::ErrorCode::Conflict,
                ..
            }
        }
    ));
    assert_eq!(read_resource(), new_resource);
}

#[test]
fn fixed_storage_evidence_round_trips_without_pinning_observed_subjects() {
    let fixture = Fixture::new();
    let registry = wire::registry::BuiltinRegistry::load(|failure| wire::commands::CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let codec = wire::protocol::ProtocolCodec::new(&registry);
    let artifacts = LocalArtifacts::new(
        fixture.blobs.clone(),
        ProtocolArtifactAdmission {
            codec: &codec,
            errors: |_: wire::commands::CodecError| PortError {
                code: core::ErrorCode::IntegrityFailed,
                diagnostics: vec![],
                retry: core::Retry::Never,
                phase: core::Phase::BeforeDispatch,
            },
        },
    );
    let document = StorageEvidence {
        kind: StorageEvidenceKind::StorageEvidence,
        format_version: 1,
        observation: StorageEvidenceObservation::Removal {
            subject_digest: codec::sha256(b"original-observed-subject"),
            materialization_generation: wire::Revision("original-materialization".into()),
            operation_id: wire::OpaqueId("original-removal".into()),
            marker_digest: codec::sha256(b"marker"),
            observation: RemovalObservation::Unknown {},
        },
    };
    let reference =
        match ready(artifacts.publish_evidence(operation("evidence"), document.clone(), call())) {
            MutationOutcome::Committed { value, .. } => value,
            outcome => panic!("evidence publication: {outcome:?}"),
        };
    assert_eq!(
        ready(artifacts.read_evidence(reference.clone(), call())).unwrap(),
        document
    );
    assert!(
        matches!(ready(artifacts.publish_evidence(operation("evidence"), document.clone(), call())),
        MutationOutcome::Unchanged { value, .. } if value == reference)
    );
    let mut changed = document.clone();
    if let StorageEvidenceObservation::Removal { observation, .. } = &mut changed.observation {
        *observation = RemovalObservation::Missing {
            fs_profile: wire::OpaqueId(fixture.objects.profile_id().into()),
        };
    }
    assert!(matches!(
        ready(artifacts.publish_evidence(operation("evidence"), changed, call())),
        MutationOutcome::Rejected { .. }
    ));
    let row = fixture
        .session
        .read(
            vec![CatalogKey::Resource {
                subject: ResourceSubject::Artifact {
                    artifact: wire::ArtifactRef {
                        kind: reference.kind.as_str().into(),
                        format_revision: reference.format_revision.get(),
                        digest: codec::canonical_json(
                            "migra/storage_evidence/1/jcs-rfc8785-v1",
                            &serde_json::to_value(document).unwrap(),
                        )
                        .unwrap()
                        .digest,
                        byte_length: wire::UInt64Decimal(reference.byte_length.to_string()),
                    },
                },
            }],
            None,
            catalog_context("evidence-read"),
        )
        .unwrap()
        .records
        .pop()
        .unwrap();
    if let CatalogBody::Resource { value } = row.body {
        assert_eq!(value.closure_members.len(), 1);
        assert!(matches!(
            value.closure_members[0],
            ResourceSubject::Blob { .. }
        ));
    } else {
        panic!("evidence resource");
    }
}

#[test]
fn prune_preserves_racing_pins_and_foreign_files_and_observes_original_missing_bytes() {
    use migra_app::storage::{PruneApply, PrunePort, PrunePrepare};
    use migra_store::{prune::LocalPrune, retention::RetentionLimits};
    for scenario in ["racing-pin", "foreign-file", "missing", "stale-generation"] {
        let fixture = Fixture::new();
        let bytes = b"preserved unless original cleanup succeeds";
        let mut upload = fixture.begin("input", bytes);
        ready(upload.append(UploadChunk {
            offset: 0,
            bytes: bytes.to_vec(),
        }))
        .unwrap();
        let (publication, _) = finish(upload);
        let subject = ResourceSubject::Blob {
            blob: publication.blob,
        };
        let row = fixture
            .session
            .read(
                vec![CatalogKey::Resource {
                    subject: subject.clone(),
                }],
                None,
                catalog_context("read-input"),
            )
            .unwrap()
            .records
            .pop()
            .unwrap();
        let CatalogBody::Resource { value: resource } = row.body else {
            panic!("resource");
        };
        let pin = publication.publication_pin.unwrap();
        assert!(matches!(
            fixture.session.execute(
                operation("release-input"),
                migra_store::catalog::CatalogChanges {
                    pins: vec![PinCommand::Transition {
                        request: PinTransitionRequestBody {
                            operation_id: wire::OpaqueId("release-input".into()),
                            pin_id: pin.id,
                            expected: pin.revision,
                            next: PinState::Released {
                                release_evidence: resource.materialization_evidence.clone()
                            },
                            evidence_refs: resource.materialization_evidence.clone(),
                        }
                    }],
                    ..Default::default()
                },
                &call()
            ),
            CatalogCommitOutcome::Committed { .. }
        ));
        let registry =
            wire::registry::BuiltinRegistry::load(|failure| wire::commands::CodecError {
                code: failure.code,
                diagnostics: vec![],
            })
            .unwrap();
        let codec = wire::protocol::ProtocolCodec::new(&registry);
        let artifacts = Arc::new(LocalArtifacts::new(
            fixture.blobs.clone(),
            ProtocolArtifactAdmission {
                codec: &codec,
                errors: |_: wire::commands::CodecError| PortError {
                    code: core::ErrorCode::IntegrityFailed,
                    diagnostics: vec![],
                    retry: core::Retry::Never,
                    phase: core::Phase::BeforeDispatch,
                },
            },
        ));
        let prune = LocalPrune::new(
            artifacts,
            RetentionLimits {
                page_size: 32,
                max_pages: 32,
                max_records: 256,
                max_bytes: 4 * 1024 * 1024,
                max_edges: 10000,
            },
        );
        let candidate = PruneCandidate {
            subject: subject.clone(),
            expected_resource_revision: resource.revision,
        };
        let PruneDecision::Eligible { proposal } = ready(prune.prepare(PrunePrepare {
            operation_id: operation("prepare"),
            candidates: vec![candidate.clone()],
            ctx: call(),
        }))
        .unwrap() else {
            panic!("eligible");
        };
        let identity = wire::storage_codec::resource_identity(&subject)
            .unwrap()
            .digest;
        let path = fixture
            .path
            .join("objects")
            .join(format!("object-{}", &identity.0[7..]));
        // Fixture stores the admitted object root under objects, independently
        // from both SQLite files. No live SQLite file is reopened here.
        match scenario {
            "racing-pin" => {
                assert!(matches!(
                    fixture.session.execute(
                        operation("racing-pin"),
                        migra_store::catalog::CatalogChanges {
                            pins: vec![PinCommand::Acquire {
                                request: PinAcquireRequestBody {
                                    operation_id: wire::OpaqueId("racing-pin".into()),
                                    pin_id: wire::OpaqueId("racing-pin".into()),
                                    subject: subject.clone(),
                                    owner: PinOwner::Run {
                                        run_id: wire::OpaqueId("other-run".into())
                                    },
                                    expected: ExpectedRevision::Absent {},
                                    evidence_refs: vec![],
                                }
                            }],
                            ..Default::default()
                        },
                        &call()
                    ),
                    CatalogCommitOutcome::Committed { .. }
                ));
            }
            "foreign-file" => {
                std::fs::write(path.join("foreign.txt"), b"preserve foreign bytes").unwrap()
            }
            "stale-generation" => {
                let outcome = fixture.session.execute(
                    operation("unrelated-catalog-operation"),
                    migra_store::catalog::CatalogChanges::default(),
                    &call(),
                );
                let CatalogCommitOutcome::Unchanged { revision, .. } = outcome else {
                    panic!("the unrelated catalog operation should only advance the journal");
                };
                let stored = ready(prune.prepare(PrunePrepare {
                    operation_id: operation("prepare"),
                    candidates: vec![candidate.clone()],
                    ctx: call(),
                }))
                .unwrap();
                assert!(
                    matches!(stored, PruneDecision::Eligible { proposal: original } if original == proposal)
                );
                let mut changed = proposal.clone();
                changed.catalog_generation = revision.clone();
                changed.scope_digest = codec::canonical_json(
                    "migra/prune-scope/1/jcs-rfc8785-v1",
                    &serde_json::json!({
                        "view": fixture.session.scope(),
                        "generation": revision,
                        "candidates": changed.candidates,
                    }),
                )
                .unwrap()
                .digest;
                assert!(matches!(
                    ready(
                        prune.apply(PruneApply {
                            operation_id: operation("changed-generation"),
                            expected: StandardScalars
                                .revision(changed.catalog_generation.0.clone())
                                .unwrap(),
                            proposal: changed,
                            ctx: call(),
                        })
                    ),
                    MutationOutcome::Rejected {
                        error: PortError {
                            code: core::ErrorCode::Conflict,
                            ..
                        }
                    }
                ));
            }
            _ => std::fs::remove_dir_all(&path).unwrap(),
        }
        let outcome = ready(
            prune.apply(PruneApply {
                operation_id: operation("apply"),
                expected: StandardScalars
                    .revision(proposal.catalog_generation.0.clone())
                    .unwrap(),
                proposal: proposal.clone(),
                ctx: call(),
            }),
        );
        if scenario == "missing" {
            assert!(matches!(outcome, MutationOutcome::Committed { value, .. }
                if matches!(value.items.as_slice(), [PruneItemResult::Missing { subject: observed, evidence }]
                    if observed == &subject && evidence.len() == 1)));
            assert!(matches!(
                ready(prune.reconcile(StandardScalars.identity(proposal.id.0).unwrap(), call()))
                    .unwrap()
                    .items
                    .as_slice(),
                [PruneItemResult::Missing { .. }]
            ));
        } else {
            assert!(matches!(outcome, MutationOutcome::Rejected { .. }));
            assert_eq!(std::fs::read(path.join("payload")).unwrap(), bytes);
            let tombstones = fixture
                .session
                .scan(CatalogScanRequest {
                    namespace: CatalogNamespace::Tombstone,
                    limit: 32,
                    cursor: None,
                    ctx: catalog_context("no-deletion-intent"),
                })
                .unwrap();
            assert!(tombstones.records.is_empty());
            if scenario == "foreign-file" {
                assert_eq!(
                    std::fs::read(path.join("foreign.txt")).unwrap(),
                    b"preserve foreign bytes"
                );
            } else if scenario == "racing-pin" {
                assert!(
                    matches!(ready(prune.prepare(PrunePrepare { operation_id: operation("recheck-after-pin"),
                    candidates: vec![candidate], ctx: call() })), Ok(PruneDecision::Blocked { pins, .. })
                    if pins == vec![wire::OpaqueId("racing-pin".into())])
                );
            }
        }
    }
}

#[test]
fn complete_project_port_reserves_retained_requests_and_replays_original_mapping() {
    use migra_app::{
        planning::*, project_requests::ProjectRequestCodec, storage::ProjectRequestReserve,
    };
    use migra_store::{
        admission::ContextualArtifactAdmission,
        management::{LocalManagementStore, ManagementStoreRegistration},
    };
    let fixture = Fixture::new();
    let registry = wire::registry::BuiltinRegistry::load(|_| {
        panic!("construction publisher is not a runtime publisher")
    })
    .unwrap();
    let admission = Arc::new(ContextualArtifactAdmission {
        registry,
        cache: Default::default(),
        errors: |_: wire::codec::CodecFailure, _: &core::ArtifactRef, _: &CallContext| PortError {
            code: core::ErrorCode::IntegrityFailed,
            diagnostics: vec![],
            retry: core::Retry::Never,
            phase: core::Phase::BeforeDispatch,
        },
    });
    let artifacts = Arc::new(LocalArtifacts::new(
        fixture.blobs.clone(),
        admission.clone(),
    ));
    let data = codec::canonical_json(
        "migra/data/1/jcs-rfc8785-v1",
        &serde_json::json!({"input":"original"}),
    )
    .unwrap();
    let data_ref = wire::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: data.digest,
        byte_length: wire::UInt64Decimal(data.bytes.len().to_string()),
    };
    let core_data = wire::raw_core::artifact(&data_ref).unwrap();
    let mut upload = fixture.begin("project-input-bytes", &data.bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: data.bytes.clone(),
    }))
    .unwrap();
    let (backing, _) = finish(upload);
    assert!(matches!(
        ready(
            artifacts.publish(ArtifactPublishRequest {
                operation_id: operation("project-input-artifact"),
                artifact: core_data.clone(),
                content: blob(&data.bytes),
                closure: closure::seal(StoredClosure {
                    root: data_ref.clone(),
                    artifacts: vec![],
                    blobs: vec![backing.blob],
                    runtimes: vec![],
                    protected_dependencies: vec![],
                    digest: codec::sha256(b"")
                })
                .unwrap(),
                expected: core::ExpectedRevision::Absent,
                ctx: call(),
            })
        ),
        MutationOutcome::Committed { .. }
    ));
    let project_id = StandardScalars.identity("project".into()).unwrap();
    let meaning_domain = "migra/project_request_meaning/1/jcs-rfc8785-v1";
    let project_catalog = fixture.project_catalog();
    let store = LocalManagementStore::compose(
        ManagementStoreRegistration {
            project: project_catalog.clone(),
            runtime: fixture.session.clone(),
            project_id: project_id.clone(),
            objects: fixture.objects.clone(),
            diagnostics: Arc::new(Diagnostics),
            authority: core_data.clone(),
            admission: admission.clone(),
            request_codec: ProjectRequestCodec::new(
                StandardScalars.name(meaning_domain.into()).unwrap(),
                StandardScalars
                    .name("migra/coverage/1/jcs-rfc8785-v1".into())
                    .unwrap(),
            ),
            archive: Arc::new(wire::diagnostic_archive::DiagnosticArchive::new(
                128,
                1024 * 1024,
            )),
            project_access: migra_store::management::ProjectPortAccess::Write {
                owner: PinOwner::ProjectLock {
                    project_id: wire::OpaqueId("project".into()),
                    worktree_id: wire::OpaqueId("worktree-with-independent-name".into()),
                    lock_digest: codec::sha256(b"locked"),
                },
            },
        },
        &call(),
    )
    .unwrap_or_else(|_| panic!("compose local management store"));
    let port = store.projects.clone();
    let request = |operation_id: &str, meaning: &[u8]| ProjectRequestReserve {
        project_id: project_id.clone(),
        record: ProjectRequestRecord {
            request_id: StandardScalars
                .identity("request-full-port".into())
                .unwrap(),
            meaning_digest: wire::raw_core::digest(&codec::sha256(meaning), meaning_domain)
                .unwrap(),
            workflow: ProjectRequestWorkflow::Management {
                command_id: StandardScalars.name("env_create".into()).unwrap(),
            },
            state: ProjectRequestState::Prepared {
                operation_id: operation(operation_id),
                closure: core_data.clone(),
                compile_attempt: None,
            },
        },
        ctx: call(),
    };
    let original_revision =
        match ready(port.reserve_request(request("original-request-operation", b"meaning"))) {
            MutationOutcome::Committed { value, revision } => {
                assert_eq!(value.revision, revision);
                revision
            }
            _ => panic!("full project request must commit"),
        };
    match ready(port.reserve_request(request("replacement-operation-must-not-run", b"meaning"))) {
        MutationOutcome::Unchanged { value, revision } => {
            assert_eq!(revision, original_revision);
            assert!(
                matches!(value.record.state, ProjectRequestState::Prepared { operation_id, .. } if operation_id.as_str() == "original-request-operation")
            );
        }
        _ => panic!("same request must retain its original mapping"),
    }
    assert!(
        matches!(ready(port.reserve_request(request("foreign-meaning-operation", b"different"))), MutationOutcome::Rejected { error } if error.code == core::ErrorCode::Conflict)
    );
    let original = ready(
        port.lookup_request(
            project_id.clone(),
            StandardScalars
                .identity("request-full-port".into())
                .unwrap(),
            call(),
        ),
    )
    .unwrap()
    .unwrap();
    assert_eq!(original.revision, original_revision);
    assert!(
        matches!(&original.record.state, ProjectRequestState::Prepared { operation_id, .. } if operation_id.as_str() == "original-request-operation")
    );
    let mut foreign = request("foreign-project-operation", b"meaning");
    foreign.project_id = StandardScalars.identity("other-project".into()).unwrap();
    assert!(matches!(
        ready(port.reserve_request(foreign)),
        MutationOutcome::Rejected { .. }
    ));
    // Attenuation must hold even when the underlying native owners are writable.
    // Reuse the same project session instead of reopening its SQLite file.
    let readonly = LocalManagementStore::compose(
        ManagementStoreRegistration {
            project: project_catalog.clone(),
            runtime: fixture.session.clone(),
            project_id: project_id.clone(),
            objects: fixture.objects.clone(),
            diagnostics: Arc::new(Diagnostics),
            authority: core_data.clone(),
            admission: admission.clone(),
            request_codec: ProjectRequestCodec::new(
                StandardScalars.name(meaning_domain.into()).unwrap(),
                StandardScalars
                    .name("migra/coverage/1/jcs-rfc8785-v1".into())
                    .unwrap(),
            ),
            archive: Arc::new(wire::diagnostic_archive::DiagnosticArchive::new(
                128,
                1024 * 1024,
            )),
            project_access: migra_store::management::ProjectPortAccess::ReadOnly,
        },
        &call(),
    )
    .unwrap_or_else(|_| panic!("readonly project port"));
    let readonly = readonly.projects;
    assert!(
        matches!(ready(readonly.reserve_request(request("readonly-reservation",b"meaning"))),
        MutationOutcome::Rejected {error} if error.code==core::ErrorCode::Denied)
    );
    let write = migra_app::storage::ProjectRecordWrite {
        operation_id: operation("readonly-put"),
        project_id: project_id.clone(),
        key: ProjectRecordKey::ArtifactNamedRef {
            name: "must-not-exist".into(),
        },
        schema: wire::raw_core::schema(
            admission
                .registry
                .contract(&wire::commands::ContractId {
                    kind: "migra.data".into(),
                    revision: 1,
                })
                .unwrap(),
        )
        .unwrap(),
        payload: core_data.clone(),
        references: vec![],
        expected: core::ExpectedRevision::Absent,
        runtime_pin_ids: vec![],
        ctx: call(),
    };
    assert!(
        matches!(ready(readonly.compare_put(write)),MutationOutcome::Rejected {error} if error.code==core::ErrorCode::Denied)
    );
    assert!(
        matches!(ready(readonly.compare_batch(migra_app::storage::ProjectRecordBatch {
        operation_id:operation("readonly-batch"),project_id:project_id.clone(),expected_generation:None,writes:vec![],read_conditions:vec![],ctx:call(),
    })),MutationOutcome::Rejected {error} if error.code==core::ErrorCode::Denied)
    );
    let retained = ready(
        readonly.lookup_request(
            project_id.clone(),
            StandardScalars
                .identity("request-full-port".into())
                .unwrap(),
            call(),
        ),
    )
    .unwrap()
    .unwrap();
    assert_eq!(retained.revision, original_revision);
    management_preparation::verify_original_preparation(
        &project_catalog,
        &project_id,
        &original,
        &core_data,
        &admission.registry,
        &store,
    );
}

#[test]
fn source_writes_preserve_beforeimages_replay_receipts_and_reject_stale_revisions() {
    use migra_app::storage::{
        SourceSnapshotPort, SourceSnapshotRequest, SourceWritePort, SourceWriteRequest,
    };
    use migra_store::{
        snapshots::{SourceRootBinding, SourceSnapshots},
        source_writes::SourceWrites,
    };
    let fixture = Fixture::new();
    let path = fixture.path.join("editable-source");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("a.toml"), b"old\r\n").unwrap();
    std::fs::write(path.join("b.toml"), b"unchanged\n").unwrap();
    let source = Arc::new(
        unix::source::SourceDirectory::admit(
            Directory::open(RootOpen {
                path: NativePath::Unix {
                    bytes: path.as_os_str().as_bytes().to_vec(),
                },
                mode: RootMode::ExistingReadWrite,
                ctx: native_context(),
            })
            .unwrap_or_else(|_| panic!("open source")),
            &native_context(),
        )
        .unwrap_or_else(|_| panic!("admit source")),
    );
    let registry = wire::registry::BuiltinRegistry::load(|failure| wire::commands::CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let protocol = wire::protocol::ProtocolCodec::new(&registry);
    let artifacts = Arc::new(LocalArtifacts::new(
        fixture.blobs.clone(),
        ProtocolArtifactAdmission {
            codec: &protocol,
            errors: |_: wire::commands::CodecError| PortError {
                code: core::ErrorCode::IntegrityFailed,
                diagnostics: vec![],
                retry: core::Retry::Never,
                phase: core::Phase::BeforeDispatch,
            },
        },
    ));
    let binding = || {
        (
            StandardScalars.identity("source-root".into()).unwrap(),
            SourceRootBinding {
                project_id: StandardScalars.identity("project".into()).unwrap(),
                worktree_id: StandardScalars.identity("worktree".into()).unwrap(),
                directory: source.clone(),
            },
        )
    };
    let snapshots =
        Arc::new(SourceSnapshots::new(fixture.blobs.clone(), artifacts, [binding()]).unwrap());
    let captured = match ready(
        snapshots.capture(SourceSnapshotRequest {
            operation_id: operation("source-before"),
            project_id: StandardScalars.identity("project".into()).unwrap(),
            worktree_id: StandardScalars.identity("worktree".into()).unwrap(),
            root_locator: StandardScalars.identity("source-root".into()).unwrap(),
            entries: ["a.toml", "b.toml"]
                .into_iter()
                .map(|name| SourceEntryRequest {
                    path: SourcePath {
                        segments: vec![name.into()],
                    },
                    role: SourceRole::NativeAsset,
                    expected_digest: None,
                    max_bytes: wire::UInt64Decimal("4096".into()),
                })
                .collect(),
            ctx: call(),
        }),
    ) {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("before capture: {outcome:?}"),
    };
    let mut upload = fixture.begin("source-new-content", b"new\n");
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: b"new\n".to_vec(),
    }))
    .unwrap();
    finish(upload);
    let writer = SourceWrites::new(
        fixture.blobs.clone(),
        fixture.project_catalog(),
        snapshots.clone(),
        [binding()],
    )
    .unwrap();
    let request = |id: &str| SourceWriteRequest {
        operation_id: operation(id),
        root_locator: StandardScalars.identity("source-root".into()).unwrap(),
        files: captured
            .entries
            .iter()
            .map(|entry| SourceFileWrite {
                path: entry.path.clone(),
                content: if entry.path.segments == ["a.toml"] {
                    wire::BlobRef {
                        digest: codec::sha256(b"new\n"),
                        byte_length: wire::UInt64Decimal("4".into()),
                    }
                } else {
                    entry.blob.clone()
                },
                expected: ExpectedRevision::Exact {
                    revision: entry.source_revision.clone(),
                },
            })
            .collect(),
        view: None,
        runtime_pin_ids: vec![],
        ctx: call(),
    };
    // The attempt stops before it writes. Another version continues it, with
    // its own name for the pin that keeps the same content.
    let mut stopped = request("write-sources");
    stopped
        .ctx
        .budget
        .limits
        .insert(StandardScalars.name("store.write_bytes".into()).unwrap(), 1);
    assert!(matches!(
        ready(writer.compare_write(stopped)),
        MutationOutcome::Unknown { .. }
    ));
    assert_eq!(std::fs::read(path.join("a.toml")).unwrap(), b"old\r\n");
    let mut continued = request("write-sources");
    continued.runtime_pin_ids = vec![StandardScalars.identity("other-name".into()).unwrap()];
    let report = match ready(writer.compare_write(continued)) {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("source write: {outcome:?}"),
    };
    assert!(matches!(
        report.items[0].outcome,
        SourceFileWriteOutcome::Written { .. }
    ));
    assert!(matches!(
        report.items[1].outcome,
        SourceFileWriteOutcome::Unchanged { .. }
    ));
    assert_eq!(std::fs::read(path.join("a.toml")).unwrap(), b"new\n");
    assert_eq!(std::fs::read(path.join("b.toml")).unwrap(), b"unchanged\n");
    std::fs::write(path.join("a.toml"), b"subsequent user edit").unwrap();
    drop(writer);
    let writer = SourceWrites::new(
        fixture.blobs.clone(),
        fixture.reopen_project_catalog(),
        snapshots,
        [binding()],
    )
    .unwrap();
    assert!(
        matches!(ready(writer.compare_write(request("write-sources"))), MutationOutcome::Unchanged { value, .. } if value == report)
    );
    let stale = match ready(writer.compare_write(request("stale-sources"))) {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("known stale result was not recorded: {outcome:?}"),
    };
    assert!(
        matches!(&stale.items[0].outcome, SourceFileWriteOutcome::Rejected { error } if error.code == wire::foundation::ProviderErrorCode::Conflict)
    );
    assert!(matches!(
        stale.items[1].outcome,
        SourceFileWriteOutcome::NotAttempted {}
    ));
    assert_eq!(
        std::fs::read(path.join("a.toml")).unwrap(),
        b"subsequent user edit"
    );
    let mut changed = request("write-sources");
    changed.files.clear();
    assert!(matches!(
        ready(writer.compare_write(changed)),
        MutationOutcome::Rejected {
            error: PortError {
                code: core::ErrorCode::Conflict,
                ..
            }
        }
    ));
}

#[test]
fn explicit_outputs_resume_original_stage_preserve_existing_files_and_replay_original_result() {
    use migra_app::storage::{Absent as OutputAbsent, ExplicitOutputPort, ExplicitOutputRequest};
    use migra_store::outputs::LocalOutputs;
    let fixture = Fixture::new();
    let path = fixture.path.join("exports");
    std::fs::create_dir(&path).unwrap();
    let root = unix::source::SourceDirectory::admit(
        Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: path.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadWrite,
            ctx: native_context(),
        })
        .unwrap_or_else(|_| panic!("open export root")),
        &native_context(),
    )
    .unwrap_or_else(|_| panic!("admit export root"));
    let outputs = LocalOutputs::new(
        fixture.blobs.clone(),
        [(
            StandardScalars.identity("export-root".into()).unwrap(),
            Arc::new(root),
        )],
    )
    .unwrap();
    let bytes = b"immutable export output";
    let mut upload = fixture.begin("export-input", bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: bytes.to_vec(),
    }))
    .unwrap();
    finish(upload);
    let request = |id: &str, name: &str, ctx| ExplicitOutputRequest {
        operation_id: operation(id),
        root_locator: StandardScalars.identity("export-root".into()).unwrap(),
        path: SourcePath {
            segments: vec![name.into()],
        },
        content: blob(bytes),
        expected: OutputAbsent::Required,
        ctx,
    };
    let mut insufficient = call();
    for (name, value) in &mut insufficient.budget.limits {
        if name.as_str() == "store.read_bytes" {
            *value = 1;
        }
    }
    assert!(
        matches!(ready(outputs.write_absent(request("export-original", "result.json", insufficient))), MutationOutcome::Unknown { operation_id, .. } if operation_id == operation("export-original"))
    );
    assert!(!path.join("result.json").exists());
    let report =
        match ready(outputs.write_absent(request("export-original", "result.json", call()))) {
            MutationOutcome::Committed { value, .. } => value,
            outcome => panic!("original output did not resume: {outcome:?}"),
        };
    assert_eq!(std::fs::read(path.join("result.json")).unwrap(), bytes);
    std::fs::remove_file(path.join("result.json")).unwrap();
    assert!(
        matches!(ready(outputs.write_absent(request("export-original", "result.json", call()))), MutationOutcome::Unchanged { value, .. } if value == report)
    );
    assert!(matches!(
        ready(outputs.write_absent(request("export-original", "different.json", call()))),
        MutationOutcome::Rejected {
            error: PortError {
                code: core::ErrorCode::Conflict,
                ..
            }
        }
    ));
    assert!(!path.join("different.json").exists());
    std::fs::write(path.join("existing.json"), b"preserve user output").unwrap();
    assert!(matches!(
        ready(outputs.write_absent(request("export-collision", "existing.json", call()))),
        MutationOutcome::Rejected { .. }
    ));
    assert_eq!(
        std::fs::read(path.join("existing.json")).unwrap(),
        b"preserve user output"
    );
    finish(fixture.begin("empty-output-input", b""));
    assert!(matches!(
        ready(outputs.write_absent(ExplicitOutputRequest {
            operation_id: operation("empty-output"),
            root_locator: StandardScalars.identity("export-root".into()).unwrap(),
            path: SourcePath {
                segments: vec!["empty.txt".into()]
            },
            content: blob(b""),
            expected: OutputAbsent::Required,
            ctx: call(),
        })),
        MutationOutcome::Committed { .. }
    ));
    assert_eq!(std::fs::read(path.join("empty.txt")).unwrap(), b"");
}

#[test]
fn recovery_publishes_complete_original_private_stage_and_retains_partial_stage() {
    let fixture = Fixture::new();
    let bytes = b"complete immutable private output";
    let mut complete = fixture.begin("complete-private", bytes);
    ready(complete.append(UploadChunk {
        offset: 0,
        bytes: bytes.to_vec(),
    }))
    .unwrap();
    drop(complete);
    let publication = match fixture
        .blobs
        .recover_blob(operation("complete-private"), call())
        .unwrap()
    {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("complete private stage did not recover: {outcome:?}"),
    };
    assert_eq!(publication.blob.digest, codec::sha256(bytes));
    let mut partial = fixture.begin("partial-private", b"incomplete immutable output");
    ready(partial.append(UploadChunk {
        offset: 0,
        bytes: b"incomplete".to_vec(),
    }))
    .unwrap();
    drop(partial);
    assert!(
        matches!(fixture.blobs.recover_blob(operation("partial-private"), call()).unwrap(), MutationOutcome::Unknown { operation_id, .. } if operation_id == operation("partial-private"))
    );
    assert!(matches!(
        ready(
            fixture
                .blobs
                .resolve_operation(operation("partial-private"), call())
        )
        .unwrap(),
        StoreOperationObservation::Unknown { .. }
    ));
    let subject = ResourceSubject::Blob {
        blob: wire::BlobRef {
            digest: codec::sha256(b"incomplete immutable output"),
            byte_length: wire::UInt64Decimal("27".into()),
        },
    };
    let retained = fixture
        .session
        .read(
            vec![CatalogKey::Resource { subject }],
            None,
            catalog_context("partial-retained"),
        )
        .unwrap();
    assert!(
        matches!(&retained.records[0].body, CatalogBody::Resource { value } if matches!(value.state, ResourceState::Reserved { .. }))
    );
}

#[test]
fn explicit_recovery_commits_original_physical_bytes_without_a_producer() {
    let fixture = Fixture::new();
    let bytes = b"original immutable output";
    let upload = fixture.begin("recover-original", bytes);
    drop(upload);
    assert!(
        matches!(fixture.blobs.recover_blob(operation("recover-original"), call()).unwrap(), MutationOutcome::Unknown { operation_id, .. } if operation_id == operation("recover-original"))
    );
    let expected = wire::BlobRef {
        digest: codec::sha256(bytes),
        byte_length: wire::UInt64Decimal(bytes.len().to_string()),
    };
    let subject = ResourceSubject::Blob {
        blob: expected.clone(),
    };
    let snapshot = fixture
        .session
        .read(
            vec![CatalogKey::Resource {
                subject: subject.clone(),
            }],
            None,
            catalog_context("recovery-reservation"),
        )
        .unwrap();
    let resource = match &snapshot.records[0].body {
        CatalogBody::Resource { value } => value,
        _ => panic!("original reserved resource"),
    };
    assert!(
        matches!(&resource.state, ResourceState::Reserved { operation_id } if operation_id.0 == "recover-original")
    );
    // Fault boundary: native publication completed; the root catalog commit
    // never ran. The actual reservation supplies the generation and subject.
    let marker = MaterializationMarker {
        kind: MaterializationMarkerKind::MaterializationMarker,
        format_version: 1,
        subject,
        materialization_generation: resource.materialization_generation.clone(),
        content: expected.clone(),
        fs_profile: wire::OpaqueId(fixture.objects.profile_id().into()),
    };
    let mut stage = fixture
        .objects
        .begin(marker, operation("physical-original"), call())
        .unwrap();
    stage.append(0, bytes).unwrap();
    let physical = stage.finish();
    assert!(
        matches!(&physical, migra_store::objects::ObjectPublication::Published { object } if matches!(object.durability, NativeDurability::Confirmed { .. }))
    );
    drop(physical);
    let recovered = match fixture
        .blobs
        .recover_blob(operation("recover-original"), call())
        .unwrap()
    {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("original recovery failed: {outcome:?}"),
    };
    assert_eq!(recovered.blob, expected);
    assert!(
        matches!(fixture.blobs.recover_blob(operation("recover-original"), call()).unwrap(), MutationOutcome::Unchanged { value, .. } if value == recovered)
    );
    let mut reader = ready(fixture.blobs.open_blob(BlobReadRequest {
        blob: blob(bytes),
        ctx: call(),
    }))
    .unwrap();
    assert_eq!(
        ready(reader.read(ReadRange {
            offset: 0,
            max_bytes: 4096
        }))
        .unwrap()
        .bytes,
        bytes
    );
    ready(reader.close()).unwrap();
}

#[test]
fn frozen_sources_replay_and_read_without_the_worktree_and_reuse_with_independent_pins() {
    use migra_app::storage::{SourceSnapshotPort, SourceSnapshotRequest};
    use migra_store::snapshots::{SourceRootBinding, SourceSnapshots};
    let fixture = Fixture::new();
    let source_path = fixture.path.join("source");
    std::fs::create_dir(&source_path).unwrap();
    std::fs::write(source_path.join("migra.toml"), b"name = 'original'\r\n").unwrap();
    let source = unix::source::SourceDirectory::admit(
        Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: source_path.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadOnly,
            ctx: native_context(),
        })
        .unwrap_or_else(|_| panic!("open source root")),
        &native_context(),
    )
    .unwrap_or_else(|_| panic!("admit source root"));
    let registry = wire::registry::BuiltinRegistry::load(|failure| wire::commands::CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let protocol = wire::protocol::ProtocolCodec::new(&registry);
    let artifacts_of = |fixture: &Fixture| {
        Arc::new(LocalArtifacts::new(
            fixture.blobs.clone(),
            ProtocolArtifactAdmission {
                codec: &protocol,
                errors: |_: wire::commands::CodecError| PortError {
                    code: core::ErrorCode::IntegrityFailed,
                    diagnostics: vec![],
                    retry: core::Retry::Never,
                    phase: core::Phase::BeforeDispatch,
                },
            },
        ))
    };
    let artifacts = artifacts_of(&fixture);
    let source = Arc::new(source);
    let roots = || {
        [(
            StandardScalars.identity("source-root".into()).unwrap(),
            SourceRootBinding {
                project_id: StandardScalars.identity("project".into()).unwrap(),
                worktree_id: StandardScalars.identity("worktree".into()).unwrap(),
                directory: source.clone(),
            },
        )]
    };
    let snapshots =
        SourceSnapshots::new(fixture.blobs.clone(), artifacts.clone(), roots()).unwrap();
    let request = |id: &str| SourceSnapshotRequest {
        operation_id: operation(id),
        project_id: StandardScalars.identity("project".into()).unwrap(),
        worktree_id: StandardScalars.identity("worktree".into()).unwrap(),
        root_locator: StandardScalars.identity("source-root".into()).unwrap(),
        entries: vec![SourceEntryRequest {
            path: SourcePath {
                segments: vec!["migra.toml".into()],
            },
            role: SourceRole::ProjectConfig,
            expected_digest: None,
            max_bytes: wire::UInt64Decimal("4096".into()),
        }],
        ctx: call(),
    };
    let first = match ready(snapshots.capture(request("capture-original"))) {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("capture failed: {outcome:?}"),
    };
    // A capture stopped after it reserved its list and before it kept the
    // bytes. It continues, unless the source has other bytes by then.
    let list = codec::canonical_json(
        "migra/source_snapshot/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "kind":"migra.source_snapshot", "format_version":1, "entries":first.entries,
            "closure_digest":first.closure_digest, "consistency":first.consistency,
            "source_root":first.source_root,
        }),
    )
    .unwrap();
    assert_eq!(list.digest, first.manifest.digest);
    let phase = codec::canonical_json(
        "migra/storage-child/1/jcs-rfc8785-v1",
        &serde_json::json!({"operation":"capture-stopped", "phase":"prepared"}),
    )
    .unwrap();
    let phase = format!("storage:{}", &phase.digest.0[7..]);
    for (reserved, continues) in [(list.bytes.as_slice(), true), (b"another list", false)] {
        let stopped = Fixture::new();
        drop(stopped.begin(&phase, reserved));
        let snapshots =
            SourceSnapshots::new(stopped.blobs.clone(), artifacts_of(&stopped), roots()).unwrap();
        match ready(snapshots.capture(request("capture-stopped"))) {
            MutationOutcome::Committed { value, .. } if continues => {
                assert_eq!(value.manifest, first.manifest)
            }
            MutationOutcome::Unknown { .. } if !continues => {}
            outcome => panic!("continued as {outcome:?}"),
        }
    }
    let second = match ready(snapshots.capture(request("capture-independent"))) {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("reuse failed: {outcome:?}"),
    };
    assert_eq!(first.manifest, second.manifest);
    assert_ne!(
        first.publication_pin.as_ref().unwrap().id,
        second.publication_pin.as_ref().unwrap().id
    );
    std::fs::write(source_path.join("migra.toml"), b"name = 'changed'\n").unwrap();
    let mut mismatched = request("capture-mismatched");
    let original_digest = codec::domain_digest(
        SourceRole::ProjectConfig.digest_domain(),
        b"name = 'original'\r\n",
    )
    .unwrap();
    mismatched.entries[0].expected_digest = Some(original_digest);
    assert!(matches!(
        ready(snapshots.capture(mismatched)),
        MutationOutcome::Rejected {
            error: PortError {
                code: core::ErrorCode::IntegrityFailed,
                ..
            }
        }
    ));
    let changed = match ready(snapshots.capture(request("capture-changed"))) {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("changed source capture failed: {outcome:?}"),
    };
    assert_ne!(changed.manifest, first.manifest);
    assert_ne!(
        changed.entries[0].source_revision,
        first.entries[0].source_revision
    );
    std::fs::remove_dir_all(&source_path).unwrap();
    assert!(matches!(
        ready(snapshots.capture(request("capture-unavailable"))),
        MutationOutcome::Rejected {
            error: PortError {
                code: core::ErrorCode::Unavailable,
                ..
            }
        }
    ));
    drop(snapshots);
    let snapshots = SourceSnapshots::new(fixture.blobs.clone(), artifacts.clone(), []).unwrap();
    assert!(
        matches!(ready(snapshots.capture(request("capture-original"))), MutationOutcome::Unchanged { value, .. } if value == first)
    );
    let raw: [u8; 32] = std::array::from_fn(|index| {
        u8::from_str_radix(&first.manifest.digest.0[7 + index * 2..9 + index * 2], 16).unwrap()
    });
    let reference = core::ArtifactRef {
        kind: StandardScalars.name(first.manifest.kind.clone()).unwrap(),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                StandardScalars
                    .name("migra/source_snapshot/1/jcs-rfc8785-v1".into())
                    .unwrap(),
                core::DigestAlgorithm::Sha256,
                raw,
            )
            .unwrap(),
        byte_length: first.manifest.byte_length.0.parse().unwrap(),
    };
    let read = ready(snapshots.read(reference, call())).unwrap();
    assert_eq!(read.entries, first.entries);
    assert!(read.publication_pin.is_none());
    let mut reader = ready(artifacts.open_blob(BlobReadRequest {
        blob: blob(b"name = 'original'\r\n"),
        ctx: call(),
    }))
    .unwrap();
    assert_eq!(
        ready(reader.read(ReadRange {
            offset: 0,
            max_bytes: 4096
        }))
        .unwrap()
        .bytes,
        b"name = 'original'\r\n"
    );
    ready(reader.close()).unwrap();
}

impl StoreDiagnostics for Diagnostics {
    fn export(
        &self,
        error: &PortError,
        _: &CallContext,
    ) -> Result<wire::foundation::PortErrorDto, PortError> {
        // This fixture spy issues no public diagnostics and cannot attest the
        // production publisher. It must never erase a real diagnostic.
        if !error.diagnostics.is_empty() {
            return Err(error.clone());
        }
        use core::ErrorCode as C;
        use wire::foundation::ProviderErrorCode as W;
        Ok(wire::foundation::PortErrorDto {
            code: match error.code {
                C::InvalidInput => W::InvalidInput,
                C::Unsupported => W::Unsupported,
                C::Denied => W::Denied,
                C::Conflict => W::Conflict,
                C::NotFound => W::NotFound,
                C::Unavailable => W::Unavailable,
                C::CursorExpired => W::CursorExpired,
                C::BudgetExceeded => W::BudgetExceeded,
                C::CancelledBeforeStart => W::CancelledBeforeStart,
                C::IntegrityFailed => W::IntegrityFailed,
                C::Internal => W::Internal,
            },
            diagnostics: vec![],
            retry: match error.retry {
                core::Retry::Never => wire::Retry::Never,
                core::Retry::SameRequest => wire::Retry::SameRequest,
                core::Retry::ReconcileFirst => wire::Retry::ReconcileFirst,
                core::Retry::AfterInput => wire::Retry::AfterInput,
                core::Retry::AfterDependency => wire::Retry::AfterDependency,
            },
            phase: match error.phase {
                core::Phase::BeforeDispatch => wire::Phase::BeforeDispatch,
                core::Phase::Observation => wire::Phase::Observation,
                core::Phase::Materialization => wire::Phase::Materialization,
                core::Phase::Reporting => wire::Phase::Reporting,
            },
        })
    }
    fn issue(&self, request: StoreDiagnosticRequest) -> PortError {
        let code = match request.source {
            StoreFailureSource::Catalog(error) => match error.code {
                CatalogErrorCode::Conflict => core::ErrorCode::Conflict,
                CatalogErrorCode::Missing => core::ErrorCode::NotFound,
                CatalogErrorCode::Inaccessible => core::ErrorCode::Denied,
                _ => core::ErrorCode::Unavailable,
            },
            StoreFailureSource::Validation(_) => core::ErrorCode::IntegrityFailed,
            StoreFailureSource::Native(_) => core::ErrorCode::Unavailable,
            StoreFailureSource::SourceValidation(
                migra_store::errors::SourceValidationError::StaleSourceRevision { .. }
                | migra_store::errors::SourceValidationError::PinNotLive { .. },
            ) => core::ErrorCode::Conflict,
            StoreFailureSource::SourceValidation(_) => core::ErrorCode::IntegrityFailed,
        };
        PortError {
            code,
            diagnostics: vec![],
            retry: core::Retry::Never,
            phase: request.phase,
        }
    }
}
fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match Future::poll(future.as_mut(), &mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("native fixture unexpectedly suspended"),
    }
}
fn operation(value: &str) -> core::OperationId {
    StandardScalars.identity(value.into()).unwrap()
}
fn call() -> CallContext {
    CallContext {
        correlation_id: StandardScalars
            .identity("fixture-invocation".into())
            .unwrap(),
        deadline: None,
        budget: core::Budget {
            limits: [
                ("catalog.records", 1000),
                ("catalog.bytes", 16 * 1024 * 1024),
                ("catalog.operations", 1000),
                ("store.read_bytes", 16 * 1024 * 1024),
                ("store.write_bytes", 16 * 1024 * 1024),
                ("store.entries", 128),
                ("store.chunks", 32),
                ("store.artifact_bytes", 1024 * 1024),
                ("store.document_items", 10000),
                ("store.document_depth", 64),
                ("source.entries", 128),
                ("source.path_segments", 32),
                ("source.read_bytes", 16 * 1024 * 1024),
                ("source.write_bytes", 16 * 1024 * 1024),
                ("source.manifest_bytes", 1024 * 1024),
                ("output.read_bytes", 16 * 1024 * 1024),
                ("output.write_bytes", 16 * 1024 * 1024),
                ("output.path_segments", 32),
            ]
            .into_iter()
            .map(|(key, value)| (StandardScalars.name(key.into()).unwrap(), value))
            .collect(),
        },
    }
}
fn catalog_context(value: &str) -> CatalogContext {
    CatalogContext {
        operation_id: operation(value),
        deadline: None,
        budget: CatalogBudget {
            limits: [
                ("catalog.records".into(), 1000),
                ("catalog.bytes".into(), 16 * 1024 * 1024),
                ("catalog.operations".into(), 1000),
            ]
            .into(),
        },
    }
}
fn native_context() -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(b"fixture".to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: 16 * 1024 * 1024,
        max_write_bytes: 16 * 1024 * 1024,
        max_entries: 128,
        max_processes: 0,
    }
}
fn directory(path: &Path) -> ManagedDirectory {
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(path)
        .unwrap();
    let root = Directory::open(RootOpen {
        path: NativePath::Unix {
            bytes: path.as_os_str().as_bytes().to_vec(),
        },
        mode: RootMode::ExistingReadWrite,
        ctx: native_context(),
    })
    .unwrap_or_else(|_| panic!("open fixture root"));
    ManagedDirectory::admit(root, &native_context())
        .unwrap_or_else(|_| panic!("supported private local filesystem required"))
}
struct Fixture {
    coordinator: Arc<StoreCoordinator<SqliteView, Diagnostics>>,
    blobs: Arc<LocalBlobs<SqliteView, Diagnostics>>,
    objects: Arc<ObjectBytes<Diagnostics>>,
    session: Arc<CatalogSession<SqliteView>>,
    path: PathBuf,
}
impl Fixture {
    fn project_catalog(&self) -> Arc<CatalogSession<SqliteView>> {
        self.open_project_catalog(true)
    }

    fn reopen_project_catalog(&self) -> Arc<CatalogSession<SqliteView>> {
        self.open_project_catalog(false)
    }

    fn open_project_catalog(&self, create: bool) -> Arc<CatalogSession<SqliteView>> {
        let root = directory(&self.path.join("project-catalog"));
        let schema = wire::SchemaRef {
            id: "fixture.catalog".into(),
            revision: 1,
            digest: codec::sha256(b"schema"),
        };
        let profile = CatalogProfile {
            id: wire::OpaqueId("fixture.sqlite".into()),
            format_revision: 1,
            reader_schema: schema.clone(),
            writer_schema: Some(schema),
            engine_version: ENGINE_VERSION.into(),
            engine_source_id: ENGINE_SOURCE_ID.into(),
            build_provenance: wire::ArtifactRef {
                kind: "fixture.build".into(),
                format_revision: 1,
                digest: codec::sha256(b"build"),
                byte_length: wire::UInt64Decimal("5".into()),
            },
            fs_profile: wire::OpaqueId(root.profile_id().into()),
        };
        let catalog = SqliteCatalog::new([(wire::OpaqueId("project-root".into()), root)]).unwrap();
        let scope = CatalogViewKind::Project {
            project_id: wire::OpaqueId("project".into()),
        };
        let open = CatalogOpenRequest {
            location: CatalogLocation {
                root_locator: wire::OpaqueId("project-root".into()),
                relative_name: "state.sqlite".into(),
            },
            view: scope.clone(),
            profile,
            ctx: catalog_context(if create {
                "create-project"
            } else {
                "reopen-project"
            }),
        };
        let view = if create {
            match catalog.create_new(CatalogCreateRequest {
                open,
                operation_id: operation("create-project"),
                expected: Absent,
            }) {
                CatalogCommitOutcome::Committed { value, .. } => value,
                _ => panic!("create project catalog"),
            }
        } else {
            catalog
                .open_existing_read_write(open)
                .expect("reopen project catalog")
        };
        Arc::new(CatalogSession::new(view, scope))
    }
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "migra-blob-flow-{}-{}-{}",
            std::process::id(),
            unix::monotonic_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        let root = directory(&path.join("catalog"));
        let objects = directory(&path.join("objects"));
        let schema = wire::SchemaRef {
            id: "fixture.catalog".into(),
            revision: 1,
            digest: codec::sha256(b"schema"),
        };
        let profile = CatalogProfile {
            id: wire::OpaqueId("fixture.sqlite".into()),
            format_revision: 1,
            reader_schema: schema.clone(),
            writer_schema: Some(schema),
            engine_version: ENGINE_VERSION.into(),
            engine_source_id: ENGINE_SOURCE_ID.into(),
            build_provenance: wire::ArtifactRef {
                kind: "fixture.build".into(),
                format_revision: 1,
                digest: codec::sha256(b"build"),
                byte_length: wire::UInt64Decimal("5".into()),
            },
            fs_profile: wire::OpaqueId(root.profile_id().into()),
        };
        let catalog = SqliteCatalog::new([(wire::OpaqueId("root".into()), root)]).unwrap();
        let scope = CatalogViewKind::Runtime {
            owner: wire::OpaqueId("fixture-owner".into()),
        };
        let view = match catalog.create_new(CatalogCreateRequest {
            open: CatalogOpenRequest {
                location: CatalogLocation {
                    root_locator: wire::OpaqueId("root".into()),
                    relative_name: "state.sqlite".into(),
                },
                view: scope.clone(),
                profile,
                ctx: catalog_context("create"),
            },
            operation_id: operation("create"),
            expected: Absent,
        }) {
            CatalogCommitOutcome::Committed { value, .. } => value,
            _ => panic!("native catalog creation must commit"),
        };
        let session = Arc::new(CatalogSession::new(view, scope));
        let diagnostics = Arc::new(Diagnostics);
        let authority = core::ArtifactRef {
            kind: StandardScalars.name("fixture.authority".into()).unwrap(),
            format_revision: StandardScalars.positive_int(1).unwrap(),
            digest: StandardScalars
                .digest(
                    StandardScalars.name("fixture".into()).unwrap(),
                    core::DigestAlgorithm::Sha256,
                    [0; 32],
                )
                .unwrap(),
            byte_length: 0,
        };
        let coordinator = Arc::new(StoreCoordinator::new(
            session.clone(),
            diagnostics.clone(),
            authority,
        ));
        let objects = Arc::new(ObjectBytes::new(objects, diagnostics));
        let blobs = LocalBlobs::new(coordinator.clone(), objects.clone()).unwrap();
        Self {
            coordinator,
            blobs: Arc::new(blobs),
            objects,
            session,
            path,
        }
    }
    fn begin(&self, id: &str, bytes: &[u8]) -> Box<dyn BlobUpload> {
        ready(self.blobs.begin_blob(UploadBegin {
            operation_id: operation(id),
            expected: blob(bytes),
            ctx: call(),
        }))
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
fn blob(bytes: &[u8]) -> core::BlobRef {
    let digest = codec::sha256(bytes);
    let mut raw = [0; 32];
    for (index, pair) in digest.0.as_bytes()[7..]
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
    {
        raw[index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    core::BlobRef {
        digest: StandardScalars
            .digest(
                StandardScalars
                    .name("migra/blob/1/raw-sha256".into())
                    .unwrap(),
                core::DigestAlgorithm::Sha256,
                raw,
            )
            .unwrap(),
        byte_length: bytes.len() as u64,
    }
}
fn finish(upload: Box<dyn BlobUpload>) -> (BlobPublish, core::Revision) {
    match ready(upload.finish()) {
        MutationOutcome::Committed { value, revision }
        | MutationOutcome::Unchanged { value, revision } => (value, revision),
        other => panic!("upload did not commit: {other:?}"),
    }
}

#[test]
fn upload_read_and_original_receipt_replay_are_one_usable_flow() {
    let fixture = Fixture::new();
    let bytes = b"immutable-migration-bytes";
    let mut upload = fixture.begin("original", bytes);
    for _ in 0..2 {
        assert_eq!(
            ready(upload.append(UploadChunk {
                offset: 0,
                bytes: bytes.to_vec()
            }))
            .unwrap()
            .accepted_length,
            bytes.len() as u64
        );
    }
    let (publication, revision) = finish(upload);
    assert_eq!(publication.publication_revision.0, revision.as_str());
    assert!(matches!(
        publication.durability,
        DurableCommitEvidence::Confirmed { .. }
    ));
    let mut reader = ready(fixture.blobs.open_blob(BlobReadRequest {
        blob: blob(bytes),
        ctx: call(),
    }))
    .unwrap();
    assert_eq!(
        ready(reader.read(ReadRange {
            offset: 0,
            max_bytes: 1024
        }))
        .unwrap()
        .bytes,
        bytes
    );
    ready(reader.close()).unwrap();
    match ready(
        fixture
            .blobs
            .resolve_operation(operation("original"), call()),
    )
    .unwrap()
    {
        StoreOperationObservation::Committed {
            result:
                StoreOperationResult::BlobPublished {
                    publication: original,
                },
            revision: original_revision,
        } => {
            assert_eq!(original, publication);
            assert_eq!(original_revision.as_str(), revision.as_str());
        }
        _ => panic!("lost original receipt"),
    }
    let mut replay = fixture.begin("original", bytes);
    assert_eq!(replay.progress().accepted_length, bytes.len() as u64);
    assert_eq!(
        ready(replay.append(UploadChunk {
            offset: 0,
            bytes: bytes.to_vec()
        }))
        .err()
        .expect("a completed upload rejects additional bytes")
        .code,
        core::ErrorCode::Conflict
    );
    let (original, original_revision) = finish(replay);
    assert_eq!(original, publication);
    assert_eq!(original_revision, revision);
    assert_eq!(
        ready(fixture.blobs.begin_blob(UploadBegin {
            operation_id: operation("original"),
            expected: blob(b"different"),
            ctx: call()
        }))
        .err()
        .unwrap()
        .code,
        core::ErrorCode::Conflict
    );
}

#[test]
fn another_operation_reuses_available_bytes_under_its_own_pin_and_receipt() {
    let fixture = Fixture::new();
    let bytes = b"same bytes";
    let publish = |id: &str| {
        let mut upload = fixture.begin(id, bytes);
        ready(upload.append(UploadChunk {
            offset: 0,
            bytes: bytes.to_vec(),
        }))
        .unwrap();
        finish(upload)
    };
    let (first, first_revision) = publish("first");
    let (second, second_revision) = publish("second");
    assert_eq!(first.blob, second.blob);
    assert_ne!(first_revision, second_revision);
    assert_ne!(first.publication_revision, second.publication_revision);
}

#[test]
fn dropped_partial_upload_is_unknown_and_original_can_finish() {
    let fixture = Fixture::new();
    let bytes = b"complete";
    let mut upload = fixture.begin("interrupted", bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: b"com".to_vec(),
    }))
    .unwrap();
    drop(upload);
    assert!(matches!(
        ready(
            fixture
                .blobs
                .resolve_operation(operation("interrupted"), call())
        )
        .unwrap(),
        StoreOperationObservation::Unknown { .. }
    ));
    let mut retry = fixture.begin("interrupted", bytes);
    assert_eq!(retry.progress().accepted_length, 3);
    ready(retry.append(UploadChunk {
        offset: 3,
        bytes: bytes[3..].to_vec(),
    }))
    .unwrap();
    finish(retry);
}

#[test]
fn another_operation_finishes_the_reservation_an_interrupted_one_left() {
    let fixture = Fixture::new();
    let bytes = b"complete";
    let publish = |id: &str| {
        let mut upload = fixture.begin(id, bytes);
        let offset = upload.progress().accepted_length;
        ready(upload.append(UploadChunk {
            offset,
            bytes: bytes[offset as usize..].to_vec(),
        }))
        .unwrap();
        finish(upload)
    };
    let mut upload = fixture.begin("interrupted", bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: b"com".to_vec(),
    }))
    .unwrap();
    drop(upload);
    let (other, revision) = publish("other");
    // The interrupted operation keeps its own prefix, pin and receipt.
    let (original, original_revision) = publish("interrupted");
    assert_eq!(original.blob, other.blob);
    assert_ne!(original.publication_pin, other.publication_pin);
    assert_ne!(original_revision, revision);
    assert_eq!(finish(fixture.begin("other", bytes)), (other, revision));

    // An aborted upload never finishes itself, and still blocks nobody.
    let bytes = b"aborted";
    assert!(matches!(
        ready(fixture.begin("aborted", bytes).abort()),
        MutationOutcome::Committed { .. } | MutationOutcome::Unchanged { .. }
    ));
    let mut upload = fixture.begin("after-abort", bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: bytes.to_vec(),
    }))
    .unwrap();
    finish(upload);
}

#[test]
fn an_interrupted_artifact_is_finished_by_its_operation_or_by_another() {
    let fixture = Fixture::new();
    let registry = wire::registry::BuiltinRegistry::load(|failure| wire::commands::CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let protocol = wire::protocol::ProtocolCodec::new(&registry);
    let artifacts = LocalArtifacts::new(
        fixture.blobs.clone(),
        ProtocolArtifactAdmission {
            codec: &protocol,
            errors: |_: wire::commands::CodecError| PortError {
                code: core::ErrorCode::IntegrityFailed,
                diagnostics: vec![],
                retry: core::Retry::Never,
                phase: core::Phase::BeforeDispatch,
            },
        },
    );
    for (name, publishers) in [
        ("same", vec!["same"]),
        ("other", vec!["other-operation", "other"]),
    ] {
        let document = codec::canonical_json(
            "migra/environment_record/1/jcs-rfc8785-v1",
            &serde_json::json!({
                "kind":"migra.environment_record","format_revision":1,"id":name,
                "state":{"type":"active","name":name,"binding_ids":[]},
            }),
        )
        .unwrap();
        let mut upload = fixture.begin(&format!("{name}-bytes"), &document.bytes);
        ready(upload.append(UploadChunk {
            offset: 0,
            bytes: document.bytes.clone(),
        }))
        .unwrap();
        let (backing, _) = finish(upload);
        let root = wire::ArtifactRef {
            kind: "migra.environment_record".into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: wire::UInt64Decimal(document.bytes.len().to_string()),
        };
        let closure = closure::seal(StoredClosure {
            root: root.clone(),
            artifacts: vec![],
            blobs: vec![backing.blob],
            runtimes: vec![],
            protected_dependencies: vec![],
            digest: codec::sha256(b""),
        })
        .unwrap();
        // Every attempt after the first sees the reservation that is there now.
        let expected = || {
            fixture
                .coordinator
                .artifact_publication_expected(&closure, &call())
                .unwrap()
        };
        let publish_expecting = |id: &str, expected, ctx| {
            ready(artifacts.publish(ArtifactPublishRequest {
                operation_id: operation(id),
                artifact: wire::raw_core::artifact(&root).unwrap(),
                content: blob(&document.bytes),
                closure: closure.clone(),
                expected,
                ctx,
            }))
        };
        let publish = |id: &str, ctx| publish_expecting(id, expected(), ctx);
        let before = expected();
        let mut stopped = call();
        stopped
            .budget
            .limits
            .insert(StandardScalars.name("store.write_bytes".into()).unwrap(), 1);
        assert!(matches!(
            publish(name, stopped),
            MutationOutcome::Rejected { .. }
        ));
        assert_ne!(expected(), before, "the stopped attempt left a reservation");
        // Members chosen by order, as `init` does, give way to the stored ones.
        let proposed = |root: &wire::ArtifactRef| {
            closure::seal(StoredClosure {
                root: root.clone(),
                blobs: vec![wire::BlobRef {
                    digest: codec::sha256(b"another member"),
                    byte_length: wire::UInt64Decimal("14".into()),
                }],
                ..closure.clone()
            })
            .unwrap()
        };
        let chosen = |proposed| {
            fixture
                .coordinator
                .stored_closure_or(proposed, &call())
                .unwrap()
        };
        assert_eq!(chosen(proposed(&root)), closure);
        let unknown = proposed(&wire::ArtifactRef {
            digest: codec::sha256(b"not stored"),
            ..root.clone()
        });
        assert_eq!(chosen(unknown.clone()), unknown);
        let published = |outcome: MutationOutcome<ArtifactPublication>| {
            assert!(matches!(
                outcome,
                MutationOutcome::Committed { value, .. } | MutationOutcome::Unchanged { value, .. }
                    if value.artifact == root
            ));
        };
        for id in publishers {
            published(publish(id, call()));
        }
        // This one looked before any of the others.
        let late = format!("{name}-late");
        published(publish_expecting(&late, before, call()));
    }
}

#[test]
fn abort_records_retention_and_keeps_original_resource_and_pin() {
    let fixture = Fixture::new();
    let bytes = b"unfinished";
    let upload = fixture.begin("abort-original", bytes);
    assert!(matches!(
        ready(upload.abort()),
        MutationOutcome::Committed {
            value: StagingDisposition::Retained { .. },
            ..
        } | MutationOutcome::Unchanged {
            value: StagingDisposition::Retained { .. },
            ..
        }
    ));
    assert!(matches!(
        ready(
            fixture
                .blobs
                .resolve_operation(operation("abort-original"), call())
        )
        .unwrap(),
        StoreOperationObservation::Committed {
            result: StoreOperationResult::StagingAborted {
                disposition: StagingDisposition::Retained { .. }
            },
            ..
        }
    ));
    let rows = fixture
        .session
        .scan(CatalogScanRequest {
            namespace: CatalogNamespace::Resource,
            limit: 32,
            cursor: None,
            ctx: catalog_context("inspect"),
        })
        .unwrap();
    assert!(rows.records.iter().any(|record| matches!(
        &record.body,
        CatalogBody::Resource {
            value: ResourceRecord {
                state: ResourceState::Reserved { .. },
                ..
            }
        }
    )));
    let pins = fixture
        .session
        .scan(CatalogScanRequest {
            namespace: CatalogNamespace::Pin,
            limit: 32,
            cursor: None,
            ctx: catalog_context("inspect"),
        })
        .unwrap();
    assert!(pins.records.iter().any(|record| matches!(
        &record.body,
        CatalogBody::Pin {
            value: PinRecord {
                state: PinState::Pending { .. },
                ..
            }
        }
    )));
}

#[test]
fn canonical_artifact_publish_read_replay_and_changed_expected_revision() {
    let fixture = Fixture::new();
    let registry = wire::registry::BuiltinRegistry::load(|failure| wire::commands::CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let protocol = wire::protocol::ProtocolCodec::new(&registry);
    let admission = ProtocolArtifactAdmission {
        codec: &protocol,
        errors: |_: wire::commands::CodecError| PortError {
            code: core::ErrorCode::IntegrityFailed,
            diagnostics: vec![],
            retry: core::Retry::Never,
            phase: core::Phase::BeforeDispatch,
        },
    };
    let artifacts = LocalArtifacts::new(fixture.blobs.clone(), admission);
    let document = codec::canonical_json(
        "migra/environment_record/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "kind":"migra.environment_record","format_revision":1,"id":"arbitrary-environment-id",
            "state":{"type":"active","name":"실험/아무-이름-47","binding_ids":[]},
        }),
    )
    .unwrap();
    let mut upload = fixture.begin("backing-blob", &document.bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: document.bytes.clone(),
    }))
    .unwrap();
    let (backing, _) = finish(upload);
    let mut raw = [0; 32];
    for (index, pair) in document.digest.0.as_bytes()[7..]
        .as_chunks::<2>()
        .0
        .iter()
        .enumerate()
    {
        raw[index] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    let artifact = core::ArtifactRef {
        kind: StandardScalars
            .name("migra.environment_record".into())
            .unwrap(),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                StandardScalars
                    .name("migra/environment_record/1/jcs-rfc8785-v1".into())
                    .unwrap(),
                core::DigestAlgorithm::Sha256,
                raw,
            )
            .unwrap(),
        byte_length: document.bytes.len() as u64,
    };
    let fixed = closure::seal(StoredClosure {
        root: wire::ArtifactRef {
            kind: "migra.environment_record".into(),
            format_revision: 1,
            digest: document.digest,
            byte_length: wire::UInt64Decimal(document.bytes.len().to_string()),
        },
        artifacts: vec![],
        blobs: vec![backing.blob],
        runtimes: vec![],
        protected_dependencies: vec![],
        digest: codec::sha256(b""),
    })
    .unwrap();
    let request = |expected| ArtifactPublishRequest {
        operation_id: operation("artifact-original"),
        artifact: artifact.clone(),
        content: blob(&document.bytes),
        closure: fixed.clone(),
        expected,
        ctx: call(),
    };
    let (published, revision) =
        match ready(artifacts.publish(request(core::ExpectedRevision::Absent))) {
            MutationOutcome::Committed { value, revision } => (value, revision),
            other => panic!("artifact did not commit: {other:?}"),
        };
    assert_eq!(published.catalog_revision.0, revision.as_str());
    // A real project commit fences the runtime pins until the project CAS
    // completes. A released pin blocks new requests but not original replay.
    use migra_app::storage::ProjectRecordWrite;
    use migra_store::projects::ProjectRecords;
    let project_session = fixture.project_catalog();
    let project = ProjectRecords::new(
        Arc::new(StoreCoordinator::new(
            project_session.clone(),
            Arc::new(Diagnostics),
            artifact.clone(),
        )),
        Arc::new(StoreCoordinator::new(
            fixture.session.clone(),
            Arc::new(Diagnostics),
            artifact.clone(),
        )),
        StandardScalars.identity("project".into()).unwrap(),
    )
    .unwrap();
    let pin_id = wire::OpaqueId("project-payload-retention".into());
    let acquired = fixture.session.execute(
        operation("acquire-project-pin"),
        migra_store::catalog::CatalogChanges {
            pins: vec![PinCommand::Acquire {
                request: PinAcquireRequestBody {
                    operation_id: wire::OpaqueId("acquire-project-pin".into()),
                    pin_id: pin_id.clone(),
                    subject: ResourceSubject::Artifact {
                        artifact: published.artifact.clone(),
                    },
                    owner: PinOwner::ProjectLock {
                        project_id: wire::OpaqueId("project".into()),
                        worktree_id: wire::OpaqueId("worktree".into()),
                        lock_digest: codec::sha256(b"lock"),
                    },
                    expected: ExpectedRevision::Absent {},
                    evidence_refs: vec![published.artifact.clone()],
                },
            }],
            store_result: Some(CatalogResultTemplate::PinChanged { id: pin_id.clone() }),
            ..Default::default()
        },
        &call(),
    );
    let pending = match acquired {
        CatalogCommitOutcome::Committed { value, .. } => {
            match value.store_result.map(|result| *result) {
                Some(StoreOperationResult::PinChanged { pin }) => pin,
                _ => panic!("pin receipt"),
            }
        }
        _ => panic!("acquire project pin"),
    };
    let activated = fixture.session.execute(
        operation("activate-project-pin"),
        migra_store::catalog::CatalogChanges {
            pins: vec![PinCommand::Transition {
                request: PinTransitionRequestBody {
                    operation_id: wire::OpaqueId("activate-project-pin".into()),
                    pin_id: pin_id.clone(),
                    expected: pending.revision,
                    next: PinState::Active {
                        binding_evidence: vec![published.artifact.clone()],
                    },
                    evidence_refs: vec![published.artifact.clone()],
                },
            }],
            store_result: Some(CatalogResultTemplate::PinChanged { id: pin_id.clone() }),
            ..Default::default()
        },
        &call(),
    );
    let active = match activated {
        CatalogCommitOutcome::Committed { value, .. } => {
            match value.store_result.map(|result| *result) {
                Some(StoreOperationResult::PinChanged { pin }) => pin,
                _ => panic!("active receipt"),
            }
        }
        _ => panic!("activate project pin"),
    };
    let write = |id: &str| ProjectRecordWrite {
        operation_id: operation(id),
        project_id: StandardScalars.identity("project".into()).unwrap(),
        key: ProjectRecordKey::Environment {
            id: wire::OpaqueId("environment".into()),
        },
        schema: core::SchemaRef {
            id: StandardScalars.name("fixture.environment".into()).unwrap(),
            revision: StandardScalars.positive_int(1).unwrap(),
            digest: blob(b"schema").digest,
        },
        payload: artifact.clone(),
        references: vec![],
        expected: core::ExpectedRevision::Absent,
        runtime_pin_ids: vec![StandardScalars.identity(pin_id.0.clone()).unwrap()],
        ctx: call(),
    };
    let original_record = match project.compare_put(write("project-put")) {
        MutationOutcome::Committed { value, .. } => value,
        outcome => panic!("project commit: {outcome:?}"),
    };
    let scanned = project
        .scan(migra_app::storage::ProjectRecordScan {
            project_id: StandardScalars.identity("project".into()).unwrap(),
            filter: ProjectRecordFilter {
                namespace: ProjectRecordNamespace::Environment,
                ids: vec!["environment".into()],
                kind: Some("migra.environment_record".into()),
            },
            page_size: 1,
            cursor: None,
            ctx: call(),
        })
        .unwrap();
    assert_eq!(scanned.items, vec![original_record.clone()]);
    let read = project
        .read(migra_app::storage::ProjectRecordRead {
            project_id: StandardScalars.identity("project".into()).unwrap(),
            key: original_record.key.clone(),
            ctx: call(),
        })
        .unwrap();
    assert_eq!(read, Some(original_record.clone()));
    // Request reservation uses the real retained artifact and project CAS path.
    let prepared = codec::canonical_json("migra/project_request/1/jcs-rfc8785-v1", &serde_json::json!({
        "kind":"migra.project_request", "format_version":1,
        "request_id":"request-original", "meaning_digest":codec::sha256(b"request-meaning"),
        "workflow":{"kind":"management", "command_id":"env.create"},
        "state":{"kind":"prepared", "operation_id":"reserve-request-original", "closure":published.artifact}
    })).unwrap();
    let request_document: wire::domain::ProjectRequestRecord =
        serde_json::from_slice(&prepared.bytes).unwrap();
    let request_ref = wire::ArtifactRef {
        kind: "migra.project_request".into(),
        format_revision: 1,
        digest: prepared.digest.clone(),
        byte_length: wire::UInt64Decimal(prepared.bytes.len().to_string()),
    };
    let request_artifact = wire::raw_core::artifact(&request_ref).unwrap();
    let mut upload = fixture.begin("request-document-bytes", &prepared.bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: prepared.bytes.clone(),
    }))
    .unwrap();
    let (request_backing, _) = finish(upload);
    let request_closure = closure::seal(StoredClosure {
        root: request_ref.clone(),
        artifacts: vec![published.artifact.clone()],
        blobs: vec![request_backing.blob],
        runtimes: vec![],
        protected_dependencies: vec![],
        digest: codec::sha256(b""),
    })
    .unwrap();
    assert!(matches!(
        ready(artifacts.publish(ArtifactPublishRequest {
            operation_id: operation("publish-request-document"),
            artifact: request_artifact.clone(),
            content: blob(&prepared.bytes),
            closure: request_closure,
            expected: core::ExpectedRevision::Absent,
            ctx: call()
        })),
        MutationOutcome::Committed { .. }
    ));
    let request_pin = wire::OpaqueId("request-project-retention".into());
    let pin = fixture.session.execute(
        operation("acquire-request-retention"),
        migra_store::catalog::CatalogChanges {
            pins: vec![PinCommand::Acquire {
                request: PinAcquireRequestBody {
                    operation_id: wire::OpaqueId("acquire-request-retention".into()),
                    pin_id: request_pin.clone(),
                    subject: ResourceSubject::Artifact {
                        artifact: request_ref.clone(),
                    },
                    owner: PinOwner::ProjectLock {
                        project_id: wire::OpaqueId("project".into()),
                        worktree_id: wire::OpaqueId("worktree".into()),
                        lock_digest: codec::sha256(b"lock"),
                    },
                    expected: ExpectedRevision::Absent {},
                    evidence_refs: vec![request_ref.clone()],
                },
            }],
            store_result: Some(CatalogResultTemplate::PinChanged {
                id: request_pin.clone(),
            }),
            ..Default::default()
        },
        &call(),
    );
    let pin = match pin {
        CatalogCommitOutcome::Committed { value, .. } => {
            match value.store_result.map(|result| *result) {
                Some(StoreOperationResult::PinChanged { pin }) => pin,
                _ => panic!("request pin receipt"),
            }
        }
        _ => panic!("request retention acquisition"),
    };
    assert!(matches!(
        fixture.session.execute(
            operation("activate-request-retention"),
            migra_store::catalog::CatalogChanges {
                pins: vec![PinCommand::Transition {
                    request: PinTransitionRequestBody {
                        operation_id: wire::OpaqueId("activate-request-retention".into()),
                        pin_id: request_pin.clone(),
                        expected: pin.revision,
                        next: PinState::Active {
                            binding_evidence: vec![request_ref.clone()]
                        },
                        evidence_refs: vec![request_ref.clone()]
                    }
                }],
                store_result: Some(CatalogResultTemplate::PinChanged {
                    id: request_pin.clone()
                }),
                ..Default::default()
            },
            &call()
        ),
        CatalogCommitOutcome::Committed { .. }
    ));
    let request_schema = wire::raw_core::schema(
        registry
            .contract(&wire::commands::ContractId {
                kind: "migra.project_request".into(),
                revision: 1,
            })
            .unwrap(),
    )
    .unwrap();
    let request_write = |document: &wire::domain::ProjectRequestRecord| {
        let bytes = codec::canonical_json(
            "migra/project_request/1/jcs-rfc8785-v1",
            &serde_json::to_value(document).unwrap(),
        )
        .unwrap();
        let payload = wire::raw_core::artifact(&wire::ArtifactRef {
            digest: bytes.digest,
            byte_length: wire::UInt64Decimal(bytes.bytes.len().to_string()),
            ..request_ref.clone()
        })
        .unwrap();
        ProjectRecordWrite {
            operation_id: operation("reserve-request-original"),
            project_id: StandardScalars.identity("project".into()).unwrap(),
            key: ProjectRecordKey::RequestReceipt {
                id: wire::OpaqueId("request-original".into()),
            },
            schema: request_schema.clone(),
            payload,
            references: vec![ResourceSubject::Artifact {
                artifact: published.artifact.clone(),
            }],
            expected: core::ExpectedRevision::Absent,
            runtime_pin_ids: vec![StandardScalars.identity(request_pin.0.clone()).unwrap()],
            ctx: call(),
        }
    };
    let reserved = match ready(Box::pin(project.reserve_prepared(
        request_write(&request_document),
        request_document.clone(),
        &artifacts,
    ))) {
        MutationOutcome::Committed { value, .. } => value,
        other => panic!("request reservation: {other:?}"),
    };
    assert!(
        matches!(ready(Box::pin(project.reserve_prepared(request_write(&request_document), request_document.clone(), &artifacts))),
        MutationOutcome::Unchanged { value, .. } if value == reserved)
    );
    let (original, request_record) = ready(Box::pin(project.lookup_request_document(
        StandardScalars.identity("project".into()).unwrap(),
        StandardScalars.identity("request-original".into()).unwrap(),
        &artifacts,
        call(),
    )))
    .unwrap()
    .unwrap();
    assert_eq!(original, request_document);
    assert_eq!(request_record, reserved);
    let mut conflicting = request_document.clone();
    conflicting.meaning_digest = codec::sha256(b"different-request-meaning");
    assert!(
        matches!(ready(Box::pin(project.reserve_prepared(request_write(&conflicting), conflicting, &artifacts))),
        MutationOutcome::Rejected { error } if error.code == core::ErrorCode::Conflict)
    );
    let alias = "검증/이름을 고정하지 않는 환경 🌍";
    let index_bytes = codec::canonical_json(
        "migra/environment_name/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "kind":"migra.environment_name", "format_version":1, "name":alias,
            "environment_id":"environment", "state":{"kind":"bound"},
        }),
    )
    .unwrap();
    let mut upload = fixture.begin("environment-index-bytes", &index_bytes.bytes);
    ready(upload.append(UploadChunk {
        offset: 0,
        bytes: index_bytes.bytes.clone(),
    }))
    .unwrap();
    let (backing, _) = finish(upload);
    let raw: [u8; 32] = std::array::from_fn(|i| {
        u8::from_str_radix(&index_bytes.digest.0[7 + i * 2..9 + i * 2], 16).unwrap()
    });
    let index_reference = core::ArtifactRef {
        kind: StandardScalars
            .name("migra.environment_name".into())
            .unwrap(),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                StandardScalars
                    .name("migra/environment_name/1/jcs-rfc8785-v1".into())
                    .unwrap(),
                core::DigestAlgorithm::Sha256,
                raw,
            )
            .unwrap(),
        byte_length: index_bytes.bytes.len() as u64,
    };
    let index_wire = wire::ArtifactRef {
        kind: "migra.environment_name".into(),
        format_revision: 1,
        digest: index_bytes.digest.clone(),
        byte_length: wire::UInt64Decimal(index_bytes.bytes.len().to_string()),
    };
    let index_closure = closure::seal(StoredClosure {
        root: index_wire.clone(),
        artifacts: vec![],
        blobs: vec![backing.blob],
        runtimes: vec![],
        protected_dependencies: vec![],
        digest: codec::sha256(b""),
    })
    .unwrap();
    assert!(matches!(
        ready(artifacts.publish(ArtifactPublishRequest {
            operation_id: operation("publish-environment-index"),
            artifact: index_reference,
            content: blob(&index_bytes.bytes),
            closure: index_closure,
            expected: core::ExpectedRevision::Absent,
            ctx: call(),
        })),
        MutationOutcome::Committed { .. }
    ));
    let index_key = ProjectRecordKey::EnvironmentName { name: alias.into() };
    assert!(matches!(
        project_session.execute(
            operation("bind-index-fixture"),
            migra_store::catalog::CatalogChanges {
                puts: vec![CatalogPut {
                    key: CatalogKey::Project {
                        key: index_key.clone()
                    },
                    body: CatalogBody::Content {
                        schema: wire::SchemaRef {
                            id: "migra.environment_name".into(),
                            revision: 1,
                            digest: codec::sha256(b"schema")
                        },
                        payload: index_wire.clone(),
                        references: vec![ResourceSubject::Artifact {
                            artifact: index_wire
                        }],
                    },
                    expected: ExpectedRevision::Absent {}
                }],
                store_result: Some(CatalogResultTemplate::ProjectWritten { key: index_key }),
                ..Default::default()
            },
            &call()
        ),
        CatalogCommitOutcome::Committed { .. }
    ));
    let resolved = ready(Box::pin(project.read_by_name(
        migra_app::storage::ProjectNameRead {
            project_id: StandardScalars.identity("project".into()).unwrap(),
            selector: ProjectUniqueSelector::EnvironmentName { name: alias.into() },
            ctx: call(),
        },
        &artifacts,
    )))
    .unwrap();
    assert!(
        matches!(resolved, ProjectNameLookup::Bound { record, .. } if *record == original_record)
    );
    let released = fixture.session.execute(
        operation("release-project-pin"),
        migra_store::catalog::CatalogChanges {
            pins: vec![PinCommand::Transition {
                request: PinTransitionRequestBody {
                    operation_id: wire::OpaqueId("release-project-pin".into()),
                    pin_id: pin_id.clone(),
                    expected: active.revision,
                    next: PinState::Released {
                        release_evidence: vec![published.artifact.clone()],
                    },
                    evidence_refs: vec![published.artifact.clone()],
                },
            }],
            store_result: Some(CatalogResultTemplate::PinChanged { id: pin_id.clone() }),
            ..Default::default()
        },
        &call(),
    );
    assert!(matches!(released, CatalogCommitOutcome::Committed { .. }));
    assert!(
        matches!(project.compare_put(write("project-put")), MutationOutcome::Unchanged { value, .. } if value == original_record)
    );
    assert!(matches!(
        project.compare_put(write("project-new-with-released-pin")),
        MutationOutcome::Rejected { .. }
    ));
    let mut reader = ready(artifacts.open_artifact(ArtifactReadRequest {
        artifact: artifact.clone(),
        ctx: call(),
    }))
    .unwrap();
    assert_eq!(
        ready(reader.read(ReadRange {
            offset: 0,
            max_bytes: 1024 * 1024
        }))
        .unwrap()
        .bytes,
        document.bytes
    );
    ready(reader.close()).unwrap();
    assert!(
        matches!(ready(artifacts.publish(request(core::ExpectedRevision::Absent))),
        MutationOutcome::Unchanged { value, revision: original } if value == published && original == revision)
    );
    assert!(matches!(
        ready(artifacts.publish(request(core::ExpectedRevision::Exact { revision }))),
        MutationOutcome::Rejected {
            error: PortError {
                code: core::ErrorCode::Conflict,
                ..
            }
        }
    ));
}
