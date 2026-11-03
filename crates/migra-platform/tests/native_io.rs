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
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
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
