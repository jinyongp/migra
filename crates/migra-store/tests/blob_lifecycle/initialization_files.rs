//! Actual native boundaries; source typechecked during implementation, execution
//! reserved for final integration. Authorization is a controlled port fixture,
//! not evidence for the host's separate real-policy conformance.
use super::*;
use migra_app::{
    execution::{
        ActorScope, AuthorizationDecision, AuthorizationPort, AuthorizationQuery,
        AuthorizationRecheck, DeniedVerdict, HandleIssuer, PermitVerdict,
    },
    management::{InitMapping, InitialSourceFile},
};
use migra_store::initialization::{
    InitializationJournal, InitializationReservationOutcome,
    files::{InitialFiles, InitialFilesAdmissionFailure, InitialFilesStop},
};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Authorization {
    actor: ActorScope,
    allow: usize,
    calls: AtomicUsize,
}
impl AuthorizationPort for Authorization {
    fn snapshot<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<core::AuthorizationSnapshot, PortError>> {
        panic!("current revalidation required")
    }
    fn authorize<'a>(
        &'a self,
        _: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        panic!("current revalidation required")
    }
    fn revalidate<'a>(
        &'a self,
        query: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        assert!(
            matches!(&query.scope,core::AuthorizationScope::ProjectInitialization{host_id,source_root} if host_id.as_str()=="fixture-owner" && !source_root.as_str().is_empty())
        );
        assert_eq!(
            query.actions,
            vec![
                core::AuthorizationAction::Read,
                core::AuthorizationAction::Management {
                    operation: core::ManagementAction::CreateProject
                }
            ]
        );
        let stamp = core::ObservationStamp {
            observed_at: StandardScalars
                .timestamp("2026-11-05T00:00:00Z".into())
                .unwrap(),
            evidence: vec![],
        };
        let snapshot = Box::new(core::AuthorizationSnapshot {
            actor: self.actor.clone(),
            scope: query.scope.clone(),
            actions: query.actions.clone(),
            rules: vec![],
            trust: core::CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation: core::CheckResult::Satisfied {
                stamp: stamp.clone(),
            },
            revocation_revision: StandardScalars.revision("policy-current".into()).unwrap(),
            evaluated_at: stamp.observed_at.clone(),
            source_policy: self.actor.policy.clone(),
            stamp,
        });
        let count = self.calls.fetch_add(1, Ordering::Relaxed) + 1;
        let result = if count > self.allow {
            AuthorizationDecision::Denied {
                snapshot,
                verdict: DeniedVerdict::Deny {
                    diagnostics: vec![],
                },
            }
        } else {
            AuthorizationDecision::Allowed {
                snapshot,
                handle: HandleIssuer::create().issue_authorization(()),
                verdict: Box::new(PermitVerdict {
                    scope: query.scope,
                    actions: query.actions,
                }),
            }
        };
        Box::pin(std::future::ready(Ok(result)))
    }
}
fn id<T>(value: &str) -> core::Id<T> {
    StandardScalars.identity(value.into()).unwrap()
}
fn files() -> Vec<InitialSourceFile> {
    ["first.toml", "second.toml", "third.toml"]
        .into_iter()
        .map(|name| {
            let bytes = format!("# {name}\nvalue = \"initial\"\n").into_bytes();
            let content = wire::raw_core::blob(&wire::BlobRef {
                digest: codec::sha256(&bytes),
                byte_length: wire::UInt64Decimal(bytes.len().to_string()),
            })
            .unwrap();
            InitialSourceFile {
                path: SourcePath {
                    segments: vec![name.into()],
                },
                content,
                bytes,
            }
        })
        .collect()
}
fn setup(
    fixture: &Fixture,
    allow: usize,
) -> (
    InitialFiles<SqliteView, Diagnostics>,
    InitMapping,
    core::Digest,
    UseCaseContext,
    Authorization,
    ProjectInitializationReservation,
) {
    let directory = Arc::new(
        migra_platform::unix::source::SourceDirectory::admit(
            Directory::open(RootOpen {
                path: NativePath::Unix {
                    bytes: fixture.path.as_os_str().as_bytes().to_vec(),
                },
                mode: RootMode::ExistingReadWrite,
                ctx: native_context(),
            })
            .unwrap_or_else(|_| panic!("source root")),
            &native_context(),
        )
        .unwrap_or_else(|_| panic!("source admission")),
    );
    let source_root = wire::OpaqueId(
        directory
            .root_identity()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    );
    let profile = wire::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: codec::sha256(b"init-profile"),
        byte_length: wire::UInt64Decimal("12".into()),
    };
    let journal = InitializationJournal::new(
        Arc::new(StoreCoordinator::new(
            fixture.session.clone(),
            Arc::new(Diagnostics),
            wire::raw_core::artifact(&profile).unwrap(),
        )),
        source_root.clone(),
    );
    // The coordinator comes from the same runtime view and native ObjectBytes.
    let journal = journal.unwrap();
    let proposed = ProjectInitializationReservation {
        request_id: wire::OpaqueId("init-files-request".into()),
        intent_digest: codec::sha256(b"full-init-intent"),
        operation_id: wire::OpaqueId("init-files-operation".into()),
        project_id: wire::OpaqueId("init-files-project".into()),
        source_root: source_root.clone(),
        host_authority: profile.clone(),
        template_profile: profile.clone(),
        requested_project_id: None,
        name: None,
    };
    let (original, revision) = match journal.reserve(proposed, &call()).unwrap() {
        InitializationReservationOutcome::Submitted(MutationOutcome::Committed {
            value,
            revision,
        }) => (value, revision),
        _ => panic!("reserve actual mapping"),
    };
    let mapping = InitMapping {
        request_id: id(&original.request_id.0),
        intent_digest: wire::raw_core::digest(
            &original.intent_digest,
            wire::initialization_journal::INTENT_DOMAIN,
        )
        .unwrap(),
        operation_id: operation(&original.operation_id.0),
        project_id: id(&original.project_id.0),
        source_root: id(&source_root.0),
        host_authority: wire::raw_core::artifact(&original.host_authority).unwrap(),
        template_profile: wire::raw_core::artifact(&original.template_profile).unwrap(),
        revision,
    };
    let actor = ActorScope {
        actor: id("test-actor"),
        principal: id("test-principal"),
        issuer: id("test-issuer"),
        audience: "native-fixture".into(),
        policy: wire::raw_core::artifact(&profile).unwrap(),
        policy_revision: StandardScalars.revision("current-policy".into()).unwrap(),
    };
    let context = UseCaseContext {
        call: call(),
        auth: HandleIssuer::create().issue_authorization(()),
        actor: actor.clone(),
    };
    let authorization = Authorization {
        actor,
        allow,
        calls: AtomicUsize::new(0),
    };
    let meaning = meaning(&original, &mapping, &files());
    (
        InitialFiles::new(fixture.blobs.clone(), source_root, directory).unwrap(),
        mapping,
        meaning,
        context,
        authorization,
        original,
    )
}
fn meaning(
    original: &ProjectInitializationReservation,
    mapping: &InitMapping,
    files: &[InitialSourceFile],
) -> core::Digest {
    let recipe = files
        .iter()
        .map(|file| SourceFileWrite {
            path: file.path.clone(),
            content: wire::BlobRef {
                digest: codec::sha256(&file.bytes),
                byte_length: wire::UInt64Decimal(file.bytes.len().to_string()),
            },
            expected: ExpectedRevision::Absent {},
        })
        .collect::<Vec<_>>();
    let meaning = wire::initialization_journal::files_meaning(
        original,
        &wire::Revision(mapping.revision.as_str().into()),
        &recipe,
    )
    .unwrap();
    wire::raw_core::digest(&meaning.digest, wire::initialization_journal::FILES_DOMAIN).unwrap()
}

#[test]
fn initial_sources_replay_original_publication_without_overwriting_later_edits() {
    let fixture = Fixture::new();
    let (writer, mapping, bound, context, authorization, original) = setup(&fixture, usize::MAX);
    let report = ready(writer.publish(&context, &authorization, &mapping, &bound, files()))
        .unwrap_or_else(|_| panic!("publish"));
    assert!(report.stop.is_none());
    assert_eq!(report.files.len(), 3);
    assert_eq!(report.blobs.len(), 3);
    let journal = InitializationJournal::new(
        Arc::new(StoreCoordinator::new(
            fixture.session.clone(),
            Arc::new(Diagnostics),
            mapping.host_authority.clone(),
        )),
        wire::OpaqueId(mapping.source_root.as_str().into()),
    )
    .unwrap();
    let restored = journal.observe_files(&call()).unwrap();
    let migra_store::initialization::InitializationFileRecipeObservation::Bound {
        original: recipe,
        ..
    } = restored
    else {
        panic!("restore original recipe")
    };
    assert_eq!(recipe.reservation, original);
    assert_eq!(recipe.reservation_revision.0, mapping.revision.as_str());
    assert_eq!(recipe.files.len(), 3);
    assert_eq!(
        recipe.bound_meaning_digest,
        wire::semantic_json::digest(&bound, wire::initialization_journal::FILES_DOMAIN).unwrap()
    );
    for file in files() {
        assert_eq!(
            std::fs::read(fixture.path.join(&file.path.segments[0])).unwrap(),
            file.bytes
        );
    }
    std::fs::write(fixture.path.join("first.toml"), b"# user edit\n").unwrap();
    assert!(
        matches!(journal.observe_files(&call()).unwrap(),migra_store::initialization::InitializationFileRecipeObservation::Bound{original,..} if original==recipe)
    );
    let replay = ready(writer.publish(&context, &authorization, &mapping, &bound, files()))
        .unwrap_or_else(|_| panic!("replay"));
    assert!(replay.stop.is_none());
    assert_eq!(replay.files.len(), 3);
    assert_eq!(replay.operation_id, mapping.operation_id);
    assert_eq!(replay.bound_operation_id, report.bound_operation_id);
    for (first, next) in report.files.iter().zip(&replay.files) {
        assert_eq!(first.operation_id, next.operation_id);
        assert!(matches!(next.original, MutationOutcome::Unchanged { .. }));
    }
    assert_eq!(
        std::fs::read(fixture.path.join("first.toml")).unwrap(),
        b"# user edit\n"
    );
    let mut changed = files();
    changed[0].bytes = b"changed = true\n".to_vec();
    changed[0].content = wire::raw_core::blob(&wire::BlobRef {
        digest: codec::sha256(&changed[0].bytes),
        byte_length: wire::UInt64Decimal(changed[0].bytes.len().to_string()),
    })
    .unwrap();
    let changed_meaning = meaning(&original, &mapping, &changed);
    let refused = ready(writer.publish(
        &context,
        &authorization,
        &mapping,
        &changed_meaning,
        changed,
    ))
    .unwrap_or_else(|_| panic!("bound conflict"));
    assert!(matches!(refused.stop, Some(InitialFilesStop::Bound)));
    assert!(refused.files.is_empty());
    assert!(refused.blobs.is_empty());
    assert_eq!(
        std::fs::read(fixture.path.join("first.toml")).unwrap(),
        b"# user edit\n"
    );
}

#[test]
fn initial_file_collision_keeps_prior_effects_and_skips_following_files() {
    let fixture = Fixture::new();
    let (writer, mapping, bound, context, authorization, _) = setup(&fixture, usize::MAX);
    std::fs::write(fixture.path.join("second.toml"), b"# pre-existing\n").unwrap();
    let report = ready(writer.publish(&context, &authorization, &mapping, &bound, files()))
        .unwrap_or_else(|_| panic!("partial"));
    assert!(matches!(report.stop, Some(InitialFilesStop::Source)));
    assert_eq!(report.files.len(), 2);
    assert_eq!(report.blobs.len(), 2);
    assert!(matches!(
        report.files[0].original,
        MutationOutcome::Committed { .. }
    ));
    assert!(!matches!(
        report.files[1].original,
        MutationOutcome::Committed { .. } | MutationOutcome::Unchanged { .. }
    ));
    assert_eq!(
        std::fs::read(fixture.path.join("first.toml")).unwrap(),
        files()[0].bytes
    );
    assert_eq!(
        std::fs::read(fixture.path.join("second.toml")).unwrap(),
        b"# pre-existing\n"
    );
    assert!(!fixture.path.join("third.toml").exists());
}

#[test]
fn current_authorization_loss_preserves_published_blobs_and_prior_files() {
    for (allow, expected_files) in [(3, 0), (4, 1)] {
        let fixture = Fixture::new();
        let (writer, mapping, bound, context, authorization, _) = setup(&fixture, allow);
        let report = ready(writer.publish(&context, &authorization, &mapping, &bound, files()))
            .unwrap_or_else(|_| panic!("revocation"));
        assert!(
            matches!(report.stop,Some(InitialFilesStop::Authorization{original,..}) if matches!(*original,InitialFilesAdmissionFailure::AuthorizationDenied{..}))
        );
        assert_eq!(report.blobs.len(), 1);
        assert_eq!(report.files.len(), expected_files);
        assert_eq!(
            fixture.path.join("first.toml").exists(),
            expected_files == 1
        );
        assert!(!fixture.path.join("second.toml").exists());
        assert!(!fixture.path.join("third.toml").exists());
    }
}

#[test]
fn reservation_authorizes_and_reuses_the_native_mapping_before_allocating_more_ids() {
    use migra_app::management::{
        AllocatedIdentity, ExpectedAbsent, IdentityPurpose, IdentitySourcePort,
        ProjectInitReservation,
    };
    use migra_store::initialization::{
        InitializationReservationObservation as Observation,
        reservation::{
            InitializationReservationFailure, InitializationReservationService, restore_mapping,
        },
    };
    struct Identities(AtomicUsize);
    impl IdentitySourcePort for Identities {
        fn allocate(
            &self,
            _: &CallContext,
            purpose: IdentityPurpose,
        ) -> Result<AllocatedIdentity, PortError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(match purpose {
                IdentityPurpose::Project => AllocatedIdentity::Project(id("auto-project-proposal")),
                IdentityPurpose::Operation => {
                    AllocatedIdentity::Operation(operation("operation-proposal"))
                }
                _ => panic!("unexpected purpose"),
            })
        }
    }
    for requested in [None, Some("explicit-project")] {
        let fixture = Fixture::new();
        let directory = migra_platform::unix::source::SourceDirectory::admit(
            Directory::open(RootOpen {
                path: NativePath::Unix {
                    bytes: fixture.path.as_os_str().as_bytes().to_vec(),
                },
                mode: RootMode::ExistingReadWrite,
                ctx: native_context(),
            })
            .unwrap_or_else(|_| panic!("open source")),
            &native_context(),
        )
        .unwrap_or_else(|_| panic!("source identity"));
        let source_root = wire::OpaqueId(
            directory
                .root_identity()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        );
        let profile = wire::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: codec::sha256(b"reservation-profile"),
            byte_length: wire::UInt64Decimal("19".into()),
        };
        let core_profile = wire::raw_core::artifact(&profile).unwrap();
        let journal = InitializationJournal::new(
            Arc::new(StoreCoordinator::new(
                fixture.session.clone(),
                Arc::new(Diagnostics),
                core_profile.clone(),
            )),
            source_root.clone(),
        )
        .unwrap();
        let actor = ActorScope {
            actor: id("actor"),
            principal: id("principal"),
            issuer: id("issuer"),
            audience: "fixture".into(),
            policy: core_profile.clone(),
            policy_revision: StandardScalars.revision("policy-current".into()).unwrap(),
        };
        let authorization = Authorization {
            actor: actor.clone(),
            allow: usize::MAX,
            calls: AtomicUsize::new(0),
        };
        let identities = Identities(AtomicUsize::new(0));
        let request = |request_id: &str| {
            let meaning = wire::initialization_journal::intent(
                fixture.session.scope(),
                &source_root,
                &wire::OpaqueId(request_id.into()),
                requested.map(|value| wire::OpaqueId(value.into())).as_ref(),
                Some("project name"),
                &profile,
            )
            .unwrap();
            ProjectInitReservation {
                call: call(),
                auth: HandleIssuer::create().issue_authorization(()),
                actor: actor.clone(),
                request_id: id(request_id),
                intent_digest: wire::raw_core::digest(
                    &meaning.digest,
                    wire::initialization_journal::INTENT_DOMAIN,
                )
                .unwrap(),
                source_root: id(&source_root.0),
                requested_project_id: requested.map(id),
                name: Some(StandardScalars.name("project name".into()).unwrap()),
                template_profile: core_profile.clone(),
                expected: ExpectedAbsent::Absent,
            }
        };
        let service = InitializationReservationService {
            journal: &journal,
            authorization: &authorization,
            identities: &identities,
            template: &core_profile,
            host_authority: &core_profile,
        };
        let (original, revision) = match ready(service.reserve(request("request-original")))
            .unwrap_or_else(|_| panic!("reserve"))
        {
            InitializationReservationOutcome::Submitted(MutationOutcome::Committed {
                value,
                revision,
            }) => (value, revision),
            _ => panic!("committed original"),
        };
        assert_eq!(
            original.project_id.0,
            requested.unwrap_or("auto-project-proposal")
        );
        let mapping = restore_mapping(&original, &revision).unwrap();
        assert_eq!(mapping.operation_id.as_str(), "operation-proposal");
        let allocated = if requested.is_some() { 1 } else { 2 };
        assert_eq!(identities.0.load(Ordering::Relaxed), allocated);
        assert!(
            matches!(ready(service.reserve(request("request-original"))).unwrap_or_else(|_|panic!("replay")),InitializationReservationOutcome::Original(Observation::Reserved{original:observed,revision:observed_revision}) if observed==original && observed_revision==revision)
        );
        assert!(
            matches!(ready(service.reserve(request("request-different"))).unwrap_or_else(|_|panic!("conflict")),InitializationReservationOutcome::Conflict{original:observed,revision:observed_revision} if observed==original && observed_revision==revision)
        );
        let denied = Authorization {
            actor: actor.clone(),
            allow: 0,
            calls: AtomicUsize::new(0),
        };
        let denied_service = InitializationReservationService {
            journal: &journal,
            authorization: &denied,
            identities: &identities,
            template: &core_profile,
            host_authority: &core_profile,
        };
        assert!(matches!(
            ready(denied_service.reserve(request("request-original"))),
            Err(InitializationReservationFailure::AuthorizationDenied { .. })
        ));
        assert_eq!(identities.0.load(Ordering::Relaxed), allocated);
    }
}
