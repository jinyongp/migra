//! Actual OS checks: intentionally run in the final integration group, not the
//! implementation-time `test:platform-policy` command.
#![cfg(unix)]

use migra_platform::{unix::Directory, *};
use std::{
    fs,
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture(PathBuf);

#[cfg(target_os = "linux")]
#[path = "native_io/private_child.rs"]
mod private_child;

#[cfg(target_os = "linux")]
fn removal_root(fixture: &Fixture) -> migra_platform::unix::catalog::ManagedDirectory {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
    migra_platform::unix::catalog::ManagedDirectory::admit(fixture.root(), &context(65536))
        .unwrap_or_else(|_| panic!("managed removal root"))
}
#[cfg(target_os = "linux")]
fn removal_tree(fixture: &Fixture, name: &str, payload: Option<&[u8]>) {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let path = fixture.0.join(name);
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&path).unwrap();
    if let Some(bytes) = payload {
        fs::write(path.join("payload"), bytes).unwrap();
        fs::set_permissions(path.join("payload"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(path.join("marker"), b"original-generation").unwrap();
    fs::set_permissions(path.join("marker"), fs::Permissions::from_mode(0o600)).unwrap();
}
#[cfg(target_os = "linux")]
fn removal_entries() -> Vec<migra_platform::unix::flat_removal::RemovalEntry> {
    use migra_platform::unix::flat_removal::RemovalEntry;
    vec![
        RemovalEntry {
            name: NativePath::Unix {
                bytes: b"payload".to_vec(),
            },
            max_bytes: u64::MAX,
        },
        RemovalEntry {
            name: NativePath::Unix {
                bytes: b"marker".to_vec(),
            },
            max_bytes: 65536,
        },
    ]
}

#[cfg(target_os = "linux")]
#[test]
fn flat_removal_keeps_the_original_guard_through_durable_completion_and_missing_reconciliation() {
    use migra_platform::unix::flat_removal::RemovalAdmission;
    let fixture = Fixture::new();
    let root = removal_root(&fixture);
    removal_tree(&fixture, "object", Some(&vec![7; 2 * 1024 * 1024]));
    let key = "0".repeat(64);
    let guard = root
        .acquire_resource_writer(&key, &context(65536))
        .unwrap_or_else(|_| panic!("guard"));
    let plan = match root
        .prepare_flat_removal(
            relative(b"object"),
            removal_entries(),
            guard,
            &key,
            context(65536),
        )
        .unwrap_or_else(|_| panic!("admit"))
    {
        RemovalAdmission::Present(plan) => plan,
        _ => panic!("present tree"),
    };
    // Large payload admission observes metadata; it does not consume a full
    // payload hash/read budget merely to prepare garbage-byte deletion.
    assert_eq!(
        plan.file(b"payload")
            .unwrap()
            .observe()
            .unwrap_or_else(|_| panic!("metadata"))
            .byte_length,
        2 * 1024 * 1024
    );
    assert_eq!(
        plan.file(b"marker")
            .unwrap()
            .read_chunk(NativeReadRange {
                offset: 0,
                max_bytes: 64
            })
            .unwrap_or_else(|_| panic!("marker"))
            .bytes,
        b"original-generation"
    );
    assert!(root.acquire_resource_writer(&key, &context(65536)).is_err());
    let completion = plan.remove();
    assert!(matches!(
        completion.outcome(),
        FsMutation::Applied {
            durability: NativeDurability::Confirmed { .. },
            ..
        }
    ));
    assert!(!fixture.0.join("object").exists());
    assert!(root.acquire_resource_writer(&key, &context(65536)).is_err());
    drop(completion);
    let guard = root
        .acquire_resource_writer(&key, &context(65536))
        .unwrap_or_else(|_| panic!("released"));
    let missing = match root
        .prepare_flat_removal(
            relative(b"object"),
            removal_entries(),
            guard,
            &key,
            context(65536),
        )
        .unwrap_or_else(|_| panic!("missing admission"))
    {
        RemovalAdmission::Missing(missing) => missing,
        _ => panic!("confirmed missing name"),
    };
    assert!(matches!(
        missing.durability(),
        NativeDurability::Confirmed { .. }
    ));
    assert!(root.acquire_resource_writer(&key, &context(65536)).is_err());
    drop(missing);
    assert!(root.acquire_resource_writer(&key, &context(65536)).is_ok());
}
#[cfg(target_os = "linux")]
#[test]
fn flat_removal_rejects_unregistered_files_links_and_foreign_guards_without_deleting_anything() {
    use std::os::unix::fs::PermissionsExt;
    let key = "0".repeat(64);
    for case in 0..5 {
        let fixture = Fixture::new();
        let root = removal_root(&fixture);
        removal_tree(&fixture, "object", Some(b"original"));
        match case {
            0 => {
                fs::write(fixture.0.join("object/unregistered"), b"preserve").unwrap();
            }
            1 => {
                fs::hard_link(
                    fixture.0.join("object/payload"),
                    fixture.0.join("other-link"),
                )
                .unwrap();
            }
            2 => {
                fs::remove_file(fixture.0.join("object/payload")).unwrap();
                fs::write(fixture.0.join("outside"), b"preserve").unwrap();
                std::os::unix::fs::symlink(
                    fixture.0.join("outside"),
                    fixture.0.join("object/payload"),
                )
                .unwrap();
            }
            3 => {
                fs::set_permissions(
                    fixture.0.join("object/payload"),
                    fs::Permissions::from_mode(0o644),
                )
                .unwrap();
            }
            _ => {}
        }
        let guard = root
            .acquire_resource_writer(&key, &context(65536))
            .unwrap_or_else(|_| panic!("guard"));
        let expected_key = if case == 4 {
            "1".repeat(64)
        } else {
            key.clone()
        };
        assert!(
            root.prepare_flat_removal(
                relative(b"object"),
                removal_entries(),
                guard,
                &expected_key,
                context(65536)
            )
            .is_err()
        );
        assert_eq!(
            fs::read(fixture.0.join("object/marker")).unwrap(),
            b"original-generation"
        );
        assert!(fixture.0.join("object/payload").exists());
    }
    let first = Fixture::new();
    let first_root = removal_root(&first);
    removal_tree(&first, "object", Some(b"original"));
    let other = Fixture::new();
    let other_root = removal_root(&other);
    let foreign = other_root
        .acquire_resource_writer(&key, &context(65536))
        .unwrap_or_else(|_| panic!("foreign guard"));
    assert!(
        first_root
            .prepare_flat_removal(
                relative(b"object"),
                removal_entries(),
                foreign,
                &key,
                context(65536)
            )
            .is_err()
    );
    assert_eq!(
        fs::read(first.0.join("object/payload")).unwrap(),
        b"original"
    );
}
#[cfg(target_os = "linux")]
#[test]
fn flat_removal_rechecks_replaced_files_or_directory_and_never_deletes_the_replacement() {
    use migra_platform::unix::flat_removal::RemovalAdmission;
    use std::os::unix::fs::PermissionsExt;
    let key = "0".repeat(64);
    for directory in [false, true] {
        let fixture = Fixture::new();
        let root = removal_root(&fixture);
        removal_tree(&fixture, "object", Some(b"original"));
        let guard = root
            .acquire_resource_writer(&key, &context(65536))
            .unwrap_or_else(|_| panic!("guard"));
        let plan = match root
            .prepare_flat_removal(
                relative(b"object"),
                removal_entries(),
                guard,
                &key,
                context(65536),
            )
            .unwrap_or_else(|_| panic!("admit"))
        {
            RemovalAdmission::Present(plan) => plan,
            _ => panic!("present"),
        };
        if directory {
            fs::rename(fixture.0.join("object"), fixture.0.join("saved-object")).unwrap();
            removal_tree(&fixture, "object", Some(b"replacement"));
        } else {
            fs::rename(
                fixture.0.join("object/payload"),
                fixture.0.join("saved-payload"),
            )
            .unwrap();
            fs::write(fixture.0.join("object/payload"), b"replacement").unwrap();
            fs::set_permissions(
                fixture.0.join("object/payload"),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }
        let completion = plan.remove();
        assert!(matches!(
            completion.outcome(),
            FsMutation::Rejected {
                error: PlatformError {
                    code: PlatformErrorCode::IdentityChanged,
                    ..
                }
            }
        ));
        assert_eq!(
            fs::read(fixture.0.join("object/payload")).unwrap(),
            b"replacement"
        );
        assert_eq!(
            fs::read(fixture.0.join(if directory {
                "saved-object/payload"
            } else {
                "saved-payload"
            }))
            .unwrap(),
            b"original"
        );
    }
}
#[cfg(target_os = "linux")]
#[test]
fn flat_removal_supports_explicit_remaining_entries_and_rejects_an_expired_attempt_before_unlink() {
    use migra_platform::unix::flat_removal::RemovalAdmission;
    let key = "0".repeat(64);
    for empty in [false, true] {
        let fixture = Fixture::new();
        let root = removal_root(&fixture);
        removal_tree(&fixture, "object", None);
        if empty {
            fs::remove_file(fixture.0.join("object/marker")).unwrap();
        }
        let guard = root
            .acquire_resource_writer(&key, &context(65536))
            .unwrap_or_else(|_| panic!("guard"));
        let plan = match root
            .prepare_flat_removal(
                relative(b"object"),
                removal_entries(),
                guard,
                &key,
                context(65536),
            )
            .unwrap_or_else(|_| panic!("admit partial"))
        {
            RemovalAdmission::Present(plan) => plan,
            _ => panic!("present partial"),
        };
        assert!(plan.file(b"payload").is_none());
        assert!(matches!(
            plan.remove().outcome(),
            FsMutation::Applied { .. }
        ));
        assert!(!fixture.0.join("object").exists());
    }
    let fixture = Fixture::new();
    let root = removal_root(&fixture);
    removal_tree(&fixture, "object", Some(b"original"));
    let guard = root
        .acquire_resource_writer(&key, &context(65536))
        .unwrap_or_else(|_| panic!("guard"));
    let mut expired = context(65536);
    expired.deadline_monotonic_ns = Some(0);
    assert!(matches!(
        root.prepare_flat_removal(relative(b"object"), removal_entries(), guard, &key, expired),
        Err(PlatformError {
            code: PlatformErrorCode::Deadline,
            ..
        })
    ));
    assert_eq!(
        fs::read(fixture.0.join("object/payload")).unwrap(),
        b"original"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn native_descriptor_child() {
    let Some(root) = std::env::var_os("MIGRA_DESCRIPTOR_TEST_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        if let Ok(path) = fs::read_link(entry.unwrap().path()) {
            assert!(
                !path.starts_with(&root),
                "a source/storage descriptor crossed exec"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn owned_source_and_duplicate_stage_descriptors_do_not_cross_exec() {
    use migra_platform::unix::source::SourceDirectory;
    let fixture = Fixture::new();
    let root =
        SourceDirectory::admit(fixture.root(), &context(1024)).unwrap_or_else(|_| panic!("source"));
    let stage = root
        .stage_owned_file(context(1024))
        .unwrap_or_else(|_| panic!("stage"));
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "native_descriptor_child", "--nocapture"])
        .env("MIGRA_DESCRIPTOR_TEST_ROOT", &fixture.0)
        .status()
        .unwrap();
    assert!(status.success());
    drop(stage);
}

#[cfg(target_os = "linux")]
#[test]
fn cooperating_source_captures_share_read_access_and_fence_complete_write_waves() {
    use migra_platform::unix::{catalog::ManagedDirectory, source::SourceDirectory};
    use std::os::unix::fs::PermissionsExt;
    let source = Fixture::new();
    let managed = Fixture::new();
    fs::set_permissions(&managed.0, fs::Permissions::from_mode(0o700)).unwrap();
    let guards = ManagedDirectory::admit(managed.root(), &context(1024))
        .unwrap_or_else(|_| panic!("guards"));
    let root =
        SourceDirectory::admit(source.root(), &context(1024)).unwrap_or_else(|_| panic!("source"));
    let first = root
        .acquire_reader(&guards, &context(1024))
        .unwrap_or_else(|_| panic!("reader1"));
    let second = root
        .acquire_reader(&guards, &context(1024))
        .unwrap_or_else(|_| panic!("reader2"));
    assert!(matches!(
        root.acquire_writer(&guards, &context(1024)),
        Err(PlatformError {
            code: PlatformErrorCode::Busy,
            ..
        })
    ));
    drop(first);
    assert!(matches!(
        root.acquire_writer(&guards, &context(1024)),
        Err(PlatformError {
            code: PlatformErrorCode::Busy,
            ..
        })
    ));
    drop(second);
    let writer = root
        .acquire_writer(&guards, &context(1024))
        .unwrap_or_else(|_| panic!("writer"));
    assert!(matches!(
        root.acquire_reader(&guards, &context(1024)),
        Err(PlatformError {
            code: PlatformErrorCode::Busy,
            ..
        })
    ));
    drop(writer);
    assert!(root.acquire_reader(&guards, &context(1024)).is_ok());
}

#[cfg(target_os = "linux")]
#[test]
fn empty_output_requires_no_payload_read_bytes() {
    use migra_platform::unix::source::SourceDirectory;
    use sha2::{Digest, Sha256};
    let fixture = Fixture::new();
    let root =
        SourceDirectory::admit(fixture.root(), &context(0)).unwrap_or_else(|_| panic!("root"));
    let stage = root
        .stage_owned_file(context(0))
        .unwrap_or_else(|_| panic!("empty stage"));
    assert!(
        matches!(root.publish_absent(stage, relative(b"empty"), b"output-root", Sha256::digest(b"").into(), context(0)), FsMutation::Applied { value, .. } if value.observation.byte_length == 0)
    );
    assert_eq!(fs::read(fixture.0.join("empty")).unwrap(), b"");
}

#[cfg(target_os = "linux")]
#[test]
fn source_compare_write_serializes_writers_preserves_beforeimage_and_rejects_stale_revision() {
    use migra_platform::unix::{
        catalog::ManagedDirectory,
        source::{SourceDirectory, SourceExpected, SourcePublishRequest},
    };
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    fs::write(fixture.0.join("document.toml"), b"original").unwrap();
    fs::set_permissions(
        fixture.0.join("document.toml"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let guards_fixture = Fixture::new();
    fs::set_permissions(&guards_fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
    let guards = ManagedDirectory::admit(guards_fixture.root(), &context(65536))
        .unwrap_or_else(|_| panic!("managed guards"));
    let root = SourceDirectory::admit(fixture.root(), &context(65536))
        .unwrap_or_else(|_| panic!("source root"));
    let old = root
        .read(relative(b"document.toml"), 65536, context(65536))
        .unwrap_or_else(|_| panic!("old source"));
    let old_digest = old.digest().unwrap_or_else(|_| panic!("old digest"));
    let original = old
        .observe(b"source-root", old_digest)
        .unwrap_or_else(|_| panic!("old revision"));
    let guard = root
        .acquire_writer(&guards, &context(65536))
        .unwrap_or_else(|_| panic!("writer guard"));
    assert!(matches!(
        root.acquire_writer(&guards, &context(65536)),
        Err(PlatformError {
            code: PlatformErrorCode::Busy,
            ..
        })
    ));
    let mut stage = root
        .stage_owned_file(context(65536))
        .unwrap_or_else(|_| panic!("replacement stage"));
    stage
        .append(0, b"replacement bytes")
        .unwrap_or_else(|_| panic!("replacement bytes"));
    let digest: [u8; 32] = Sha256::digest(b"replacement bytes").into();
    let after = match root.compare_publish(
        stage,
        &guard,
        SourcePublishRequest {
            relative: relative(b"document.toml"),
            root_scope: b"source-root",
            expected: SourceExpected::Exact {
                revision: original.revision,
            },
            expected_sha256: digest,
            ctx: context(65536),
        },
    ) {
        FsMutation::Applied {
            value,
            durability: NativeDurability::Confirmed { .. },
        } => value.observation,
        _ => panic!("source CAS publication"),
    };
    assert_eq!(after.byte_length, 17);
    assert_eq!(
        fs::read(fixture.0.join("document.toml")).unwrap(),
        b"replacement bytes"
    );
    assert_eq!(
        fs::metadata(fixture.0.join("document.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    let mut retained = root
        .retained_beforeimage(
            &guard,
            original.object_identity,
            old_digest,
            8,
            context(65536),
        )
        .unwrap_or_else(|_| panic!("retained beforeimage"));
    assert_eq!(
        retained
            .read_chunk(NativeReadRange {
                offset: 0,
                max_bytes: 64
            })
            .unwrap_or_else(|_| panic!("retained bytes"))
            .bytes,
        b"original"
    );
    let mut second_context = context(65536);
    second_context.operation_id = NativeOperationId(b"stale-source-attempt".to_vec());
    let mut stale = root
        .stage_owned_file(second_context)
        .unwrap_or_else(|_| panic!("stale stage"));
    stale
        .append(0, b"must not replace")
        .unwrap_or_else(|_| panic!("stale bytes"));
    let mut stale_context = context(65536);
    stale_context.operation_id = NativeOperationId(b"stale-source-attempt".to_vec());
    assert!(matches!(
        root.compare_publish(
            stale,
            &guard,
            SourcePublishRequest {
                relative: relative(b"document.toml"),
                root_scope: b"source-root",
                expected: SourceExpected::Exact {
                    revision: original.revision
                },
                expected_sha256: Sha256::digest(b"must not replace").into(),
                ctx: stale_context,
            },
        ),
        FsMutation::Rejected {
            error: PlatformError {
                code: PlatformErrorCode::IdentityChanged,
                ..
            }
        }
    ));
    assert_eq!(
        fs::read(fixture.0.join("document.toml")).unwrap(),
        b"replacement bytes"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn owned_output_stage_recovers_and_resync_requires_the_original_file_identity() {
    use migra_platform::unix::source::SourceDirectory;
    use sha2::{Digest, Sha256};
    let fixture = Fixture::new();
    let root = SourceDirectory::admit(fixture.root(), &context(65536))
        .unwrap_or_else(|_| panic!("source root"));
    let mut stage = root
        .stage_owned_file(context(65536))
        .unwrap_or_else(|_| panic!("owned stage"));
    stage
        .append(0, b"immutable export")
        .unwrap_or_else(|_| panic!("write stage"));
    let identity = stage
        .object_identity()
        .unwrap_or_else(|_| panic!("native identity"));
    drop(stage);
    let stage = root
        .recover_owned_file(context(65536))
        .unwrap_or_else(|_| panic!("recover original stage"));
    assert_eq!(stage.byte_length(), 16);
    assert_eq!(
        stage
            .object_identity()
            .unwrap_or_else(|_| panic!("recovered identity")),
        identity
    );
    let digest: [u8; 32] = Sha256::digest(b"immutable export").into();
    let published = match root.publish_absent(
        stage,
        relative(b"export.json"),
        b"output-root",
        digest,
        context(65536),
    ) {
        FsMutation::Applied {
            value,
            durability: NativeDurability::Confirmed { .. },
        } => value,
        _ => panic!("verified absent publication"),
    };
    assert_eq!(published.observation.object_identity, identity);
    let resumed = root
        .resync_published(
            relative(b"export.json"),
            b"output-root",
            identity,
            digest,
            16,
            context(65536),
        )
        .unwrap_or_else(|_| panic!("resync original file"));
    assert_eq!(resumed.revision, published.observation.revision);
    fs::remove_file(fixture.0.join("export.json")).unwrap();
    fs::write(fixture.0.join("export.json"), b"immutable export").unwrap();
    assert!(matches!(
        root.resync_published(
            relative(b"export.json"),
            b"output-root",
            identity,
            digest,
            16,
            context(65536)
        ),
        Err(PlatformError {
            code: PlatformErrorCode::IdentityChanged,
            ..
        })
    ));
}

#[test]
fn file_stage_sync_rejects_content_changed_after_hashing() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let mut stage = root
        .stage_file(context(100))
        .unwrap_or_else(|_| panic!("file stage"));
    stage
        .append(0, b"original")
        .unwrap_or_else(|_| panic!("write"));
    stage.digest().unwrap_or_else(|_| panic!("hash"));
    let staging = fs::read_dir(&fixture.0)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .as_bytes()
                .starts_with(b".migra-stage-")
        })
        .unwrap();
    fs::write(staging, b"modified").unwrap();
    assert!(matches!(
        stage.sync(),
        Err(PlatformError {
            code: PlatformErrorCode::IdentityChanged,
            ..
        })
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn managed_root_permission_changes_are_rejected_after_admission() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new();
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
    let root =
        migra_platform::unix::catalog::ManagedDirectory::admit(fixture.root(), &context(65536))
            .unwrap_or_else(|_| panic!("admit private root"));
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        root.sync_metadata(&context(65536)),
        Err(PlatformError {
            code: PlatformErrorCode::PermissionDenied,
            ..
        })
    ));
}

#[test]
fn content_changed_after_hash_cannot_be_blessed_by_a_later_sync() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let mut stage = root
        .stage_directory(context(65536))
        .unwrap_or_else(|_| panic!("stage"));
    stage
        .create_entry(StageEntry {
            relative: relative(b"payload"),
            kind: StageKind::RegularFile,
            private_executable: false,
        })
        .unwrap_or_else(|_| panic!("payload"));
    stage
        .append(&relative(b"payload"), 0, b"original")
        .unwrap_or_else(|_| panic!("append"));
    stage
        .digest_registered(&relative(b"payload"))
        .unwrap_or_else(|_| panic!("hash"));
    let staging = fs::read_dir(&fixture.0)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .as_bytes()
                .starts_with(b".migra-tree-stage-")
        })
        .unwrap();
    fs::write(staging.join("payload"), b"modified").unwrap();
    assert!(matches!(
        stage.sync(),
        Err(PlatformError {
            code: PlatformErrorCode::IdentityChanged,
            ..
        })
    ));
    assert_eq!(fs::read(staging.join("payload")).unwrap(), b"modified");
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "migra-native-{}-{}-{}",
            std::process::id(),
            migra_platform::unix::monotonic_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn root(&self) -> Directory {
        Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: self.0.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadWrite,
            ctx: context(65536),
        })
        .unwrap_or_else(|_| panic!("open fixture"))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn context(read: u64) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(b"native-fixture".to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: read,
        max_write_bytes: 65536,
        max_entries: 32,
        max_processes: 1,
    }
}
fn relative(bytes: &[u8]) -> RelativePath {
    RelativePath {
        segments: vec![NativePath::Unix {
            bytes: bytes.to_vec(),
        }],
    }
}

#[test]
fn nofollow_checks_ancestors_and_final_entries() {
    let fixture = Fixture::new();
    let outside = Fixture::new();
    fs::write(outside.0.join("secret"), b"must not follow").unwrap();
    std::os::unix::fs::symlink(&outside.0, fixture.0.join("link")).unwrap();
    let root = fixture.root();
    let request = ReadOpen {
        relative: RelativePath {
            segments: vec![
                NativePath::Unix {
                    bytes: b"link".to_vec(),
                },
                NativePath::Unix {
                    bytes: b"secret".to_vec(),
                },
            ],
        },
        expected_identity: None,
        max_bytes: 100,
        ctx: context(100),
    };
    assert!(root.read(request).is_err());
    std::os::unix::fs::symlink(outside.0.join("secret"), fixture.0.join("final")).unwrap();
    assert!(
        root.read(ReadOpen {
            relative: relative(b"final"),
            expected_identity: None,
            max_bytes: 100,
            ctx: context(100)
        })
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn source_revisions_bind_root_scope_path_object_and_bytes() {
    use migra_platform::unix::source::SourceDirectory;
    let fixture = Fixture::new();
    fs::write(fixture.0.join("first"), b"same").unwrap();
    fs::write(fixture.0.join("second"), b"same").unwrap();
    let root = SourceDirectory::admit(fixture.root(), &context(65536))
        .unwrap_or_else(|_| panic!("supported local source root"));
    let first = root
        .read(relative(b"first"), 100, context(65536))
        .unwrap_or_else(|_| panic!("first source"));
    let second = root
        .read(relative(b"second"), 100, context(65536))
        .unwrap_or_else(|_| panic!("second source"));
    let digest = first.digest().unwrap_or_else(|_| panic!("source digest"));
    let original = first
        .observe(b"root-one", digest)
        .unwrap_or_else(|_| panic!("source observation"));
    assert_ne!(
        original.revision,
        first
            .observe(b"root-two", digest)
            .unwrap_or_else(|_| panic!("other root scope"))
            .revision
    );
    let other = second
        .observe(
            b"root-one",
            second
                .digest()
                .unwrap_or_else(|_| panic!("other source digest")),
        )
        .unwrap_or_else(|_| panic!("other observation"));
    assert_ne!(original.object_identity, other.object_identity);
    assert_ne!(original.revision, other.revision);
    fs::write(fixture.0.join("unrelated"), b"other").unwrap();
    assert_eq!(
        original.revision,
        first
            .observe(b"root-one", digest)
            .unwrap_or_else(|_| panic!("unrelated write"))
            .revision
    );
    fs::write(fixture.0.join("first"), b"edit").unwrap();
    assert!(first.observe(b"root-one", digest).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn source_domain_hash_streams_raw_bytes_without_modifying_newlines() {
    use migra_platform::unix::source::SourceDirectory;
    let fixture = Fixture::new();
    fs::write(fixture.0.join("source"), b"key = 1\r\n").unwrap();
    let root = SourceDirectory::admit(fixture.root(), &context(65536))
        .unwrap_or_else(|_| panic!("supported local source root"));
    let source = root
        .read(relative(b"source"), 100, context(65536))
        .unwrap_or_else(|_| panic!("source file"));
    let framed = source
        .digest_domain(b"migra/source/project_config/1/raw")
        .unwrap_or_else(|_| panic!("domain digest"));
    let raw = source.digest().unwrap_or_else(|_| panic!("raw digest"));
    assert_ne!(framed, raw);
    assert_eq!(
        framed
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "d9d05568d4ed95296de266faffd0b0d1e23fd052d3f698fac13a490ed981fde0"
    );
    let observed = source
        .read_chunk(NativeReadRange {
            offset: 0,
            max_bytes: 100,
        })
        .unwrap_or_else(|_| panic!("source read"));
    assert_eq!(observed.bytes, b"key = 1\r\n");
}

#[test]
fn reads_consume_a_total_budget_and_reject_changes_between_chunks() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("data"), b"abcdef").unwrap();
    let root = fixture.root();
    let file = root
        .read(ReadOpen {
            relative: relative(b"data"),
            expected_identity: None,
            max_bytes: 6,
            ctx: context(3),
        })
        .unwrap_or_else(|_| panic!("open"));
    let first = file
        .read_chunk(NativeReadRange {
            offset: 0,
            max_bytes: 6,
        })
        .unwrap_or_else(|_| panic!("read"));
    assert_eq!(first.bytes, b"abc");
    assert!(!first.end);
    assert!(matches!(
        file.read_chunk(NativeReadRange {
            offset: 3,
            max_bytes: 1
        }),
        Err(PlatformError {
            code: PlatformErrorCode::BudgetExceeded,
            ..
        })
    ));
    let file = root
        .read(ReadOpen {
            relative: relative(b"data"),
            expected_identity: None,
            max_bytes: 6,
            ctx: context(20),
        })
        .unwrap_or_else(|_| panic!("open"));
    file.read_chunk(NativeReadRange {
        offset: 0,
        max_bytes: 1,
    })
    .unwrap_or_else(|_| panic!("read"));
    fs::write(fixture.0.join("data"), b"changed").unwrap();
    assert!(matches!(
        file.read_chunk(NativeReadRange {
            offset: 1,
            max_bytes: 1
        }),
        Err(PlatformError {
            code: PlatformErrorCode::IdentityChanged,
            ..
        })
    ));
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
#[test]
fn append_offsets_and_no_replace_publication_preserve_existing_bytes() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let mut stage = root
        .stage_file(context(100))
        .unwrap_or_else(|_| panic!("stage"));
    stage
        .append(0, b"first")
        .unwrap_or_else(|_| panic!("append"));
    assert!(matches!(
        stage.append(0, b"bad"),
        Err(PlatformError {
            code: PlatformErrorCode::IdentityChanged,
            ..
        })
    ));
    stage.sync().unwrap_or_else(|_| panic!("sync"));
    assert!(matches!(
        stage.publish(&root, relative(b"asset")),
        FsMutation::Applied { .. }
    ));
    let mut second = root
        .stage_file(context(100))
        .unwrap_or_else(|_| panic!("stage"));
    second
        .append(0, b"replacement")
        .unwrap_or_else(|_| panic!("append"));
    second.sync().unwrap_or_else(|_| panic!("sync"));
    assert!(matches!(
        second.publish(&root, relative(b"asset")),
        FsMutation::Rejected {
            error: PlatformError {
                code: PlatformErrorCode::AlreadyExists,
                ..
            }
        }
    ));
    assert_eq!(fs::read(fixture.0.join("asset")).unwrap(), b"first");
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
#[test]
fn registered_payload_and_marker_publish_as_one_tree() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let mut stage = root
        .stage_directory(context(100))
        .unwrap_or_else(|_| panic!("tree stage"));
    stage
        .create_entry(StageEntry {
            relative: relative(b"data"),
            kind: StageKind::RegularFile,
            private_executable: false,
        })
        .unwrap_or_else(|_| panic!("payload entry"));
    stage
        .create_entry(StageEntry {
            relative: relative(b"marker"),
            kind: StageKind::RegularFile,
            private_executable: false,
        })
        .unwrap_or_else(|_| panic!("marker entry"));
    stage
        .append(&relative(b"data"), 0, b"payload")
        .unwrap_or_else(|_| panic!("payload"));
    stage
        .append(&relative(b"marker"), 0, b"generation-1")
        .unwrap_or_else(|_| panic!("marker"));
    assert!(
        stage
            .read_registered(
                &relative(b"data"),
                NativeReadRange {
                    offset: 0,
                    max_bytes: 7
                }
            )
            .is_ok_and(|chunk| chunk.bytes == b"payload")
    );
    assert!(matches!(
        stage.sync().unwrap_or_else(|_| panic!("tree sync")),
        NativeDurability::Unknown { .. }
    ));
    assert!(matches!(
        stage.publish(&root, relative(b"object")),
        FsMutation::Applied { .. }
    ));
    let object = root
        .open_directory(relative(b"object"), &context(100))
        .unwrap_or_else(|_| panic!("published directory"));
    let data = object
        .read(ReadOpen {
            relative: relative(b"data"),
            expected_identity: None,
            max_bytes: 100,
            ctx: context(100),
        })
        .unwrap_or_else(|_| panic!("published payload"));
    assert!(
        data.read_chunk(NativeReadRange {
            offset: 0,
            max_bytes: 100
        })
        .is_ok_and(|chunk| chunk.bytes == b"payload")
    );
    assert_eq!(
        fs::read(fixture.0.join("object/marker")).unwrap(),
        b"generation-1"
    );
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
#[test]
fn unregistered_tree_children_block_publication() {
    let fixture = Fixture::new();
    let root = fixture.root();
    let mut stage = root
        .stage_directory(context(100))
        .unwrap_or_else(|_| panic!("tree stage"));
    assert!(matches!(
        stage.sync().unwrap_or_else(|_| panic!("empty tree sync")),
        NativeDurability::Unknown { .. }
    ));
    let staging = fs::read_dir(&fixture.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .as_bytes()
                .starts_with(b".migra-tree-stage-")
        })
        .unwrap();
    fs::write(staging.join("unexpected"), b"preserve me").unwrap();
    assert!(matches!(
        stage.publish(&root, relative(b"object")),
        FsMutation::Rejected {
            error: PlatformError {
                code: PlatformErrorCode::IdentityChanged,
                ..
            }
        }
    ));
    assert!(!fixture.0.join("object").exists());
    assert_eq!(
        fs::read(staging.join("unexpected")).unwrap(),
        b"preserve me"
    );
}
