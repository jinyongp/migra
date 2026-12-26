//! Native I/O fixtures, reserved for the final integration verification group.
#![cfg(any(unix, windows))]
use migra_platform::{PlatformErrorCode, input::ExplicitInputs};
use std::{
    fs,
    io::Cursor,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "migra-explicit-input-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn explicit_files_are_bound_to_the_invocation_directory_and_byte_limit() {
    let scratch = Scratch::new();
    fs::write(scratch.0.join("request.json"), b"12345").unwrap();
    let inputs = ExplicitInputs::new(scratch.0.clone(), Cursor::new(Vec::<u8>::new())).unwrap();
    assert_eq!(
        inputs
            .file(std::path::Path::new("request.json"), 5)
            .unwrap(),
        b"12345"
    );
    assert_eq!(
        inputs
            .file(std::path::Path::new("request.json"), 4)
            .unwrap_err()
            .code,
        PlatformErrorCode::BudgetExceeded
    );
    assert_eq!(
        inputs
            .file(std::path::Path::new("absent.json"), 5)
            .unwrap_err()
            .code,
        PlatformErrorCode::Missing
    );
}
#[cfg(unix)]
#[test]
fn fifo_and_directory_inputs_reject_without_blocking_for_a_writer() {
    let scratch = Scratch::new();
    #[cfg(target_os = "linux")]
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        scratch.0.join("pipe"),
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .unwrap();
    #[cfg(not(target_os = "linux"))]
    assert!(
        std::process::Command::new("/usr/bin/mkfifo")
            .arg(scratch.0.join("pipe"))
            .status()
            .unwrap()
            .success()
    );
    let inputs = ExplicitInputs::new(scratch.0.clone(), Cursor::new(Vec::<u8>::new())).unwrap();
    assert_eq!(
        inputs
            .file(std::path::Path::new("pipe"), 1024)
            .unwrap_err()
            .code,
        PlatformErrorCode::InvalidPath
    );
    assert_eq!(
        inputs.file(&scratch.0, 1024).unwrap_err().code,
        PlatformErrorCode::InvalidPath
    );
}

#[cfg(windows)]
#[test]
fn device_names_and_alternate_streams_reject_as_files() {
    let scratch = Scratch::new();
    let inputs = ExplicitInputs::new(scratch.0.clone(), Cursor::new([])).unwrap();
    for path in [
        r"NUL.json",
        r"request.json:stream",
        r"\\.\pipe\migra-fixture",
    ] {
        assert_eq!(
            inputs
                .file(std::path::Path::new(path), 16)
                .unwrap_err()
                .code,
            PlatformErrorCode::InvalidPath
        );
    }
}

#[cfg(windows)]
#[test]
fn explicit_input_does_not_follow_a_directory_junction() {
    let scratch = Scratch::new();
    fs::create_dir(scratch.0.join("target")).unwrap();
    fs::write(scratch.0.join("target/request.json"), b"12345").unwrap();
    assert!(
        std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "mklink", "/J", "junction", "target"])
            .current_dir(&scratch.0)
            .status()
            .unwrap()
            .success()
    );
    let inputs = ExplicitInputs::new(scratch.0.clone(), Cursor::new([])).unwrap();
    assert_eq!(
        inputs
            .file(std::path::Path::new("target/request.json"), 5)
            .unwrap(),
        b"12345"
    );
    assert_eq!(
        inputs
            .file(std::path::Path::new("junction/request.json"), 5)
            .unwrap_err()
            .code,
        PlatformErrorCode::InvalidPath
    );
}

#[cfg(windows)]
#[test]
fn a_file_beside_a_database_may_go_while_the_database_is_checked() {
    use migra_platform::{
        FsMutation, NativeOperationId, NativePath, PlatformContext, RelativePath, RootMode,
        RootOpen, windows::Directory, windows::catalog::ManagedDirectory,
    };
    use sha2::{Digest, Sha256};
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt};

    if std::env::var_os("MIGRA_EXPECT_NTFS_ARTIFACT_DURABILITY").is_none() {
        return;
    }
    let scratch = Scratch::new();
    let private_root = scratch.0.join("private");
    let context = || PlatformContext {
        operation_id: NativeOperationId(b"windows-sidecar-test".to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: 16,
        max_write_bytes: 16,
        max_entries: 32,
        max_processes: 0,
    };
    let open_private = || {
        Directory::open(RootOpen {
            path: NativePath::Windows {
                utf16: private_root.as_os_str().encode_wide().collect(),
            },
            mode: RootMode::CreatePrivateIfAbsent,
            ctx: context(),
        })
        .unwrap_or_else(|cause| panic!("{:?}", cause.code))
    };
    let root = open_private();
    let mut stage = root
        .stage_file(context())
        .unwrap_or_else(|cause| panic!("{:?}", cause.code));
    stage
        .append(0, b"database")
        .unwrap_or_else(|cause| panic!("{:?}", cause.code));
    stage
        .sync_verified(&Sha256::digest(b"database").into())
        .unwrap_or_else(|cause| panic!("{:?}", cause.code));
    let name = RelativePath {
        segments: vec![NativePath::Windows {
            utf16: "target.sqlite".encode_utf16().collect(),
        }],
    };
    assert!(matches!(
        stage.publish(&root, name),
        FsMutation::Applied { .. }
    ));
    let managed = std::sync::Arc::new(
        ManagedDirectory::admit(open_private(), &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code)),
    );
    let target = managed
        .sqlite_target("target.sqlite", &context())
        .unwrap_or_else(|cause| panic!("{:?}, OS code {:?}", cause.code, cause.os_code));
    let check = |state: &str| {
        target.recheck(&context()).unwrap_or_else(|cause| {
            panic!("{state}: {:?}, OS code {:?}", cause.code, cause.os_code)
        });
    };
    let wal = private_root.join("target.sqlite-wal");
    fs::write(&wal, b"wal").unwrap();
    check("present");

    // Its name stays while another handle is open, but nobody can open it.
    let (delete, share_all, delete_on_close) = (0x0001_0000, 7, 0x0400_0000);
    let shared = || {
        let mut options = fs::OpenOptions::new();
        options.share_mode(share_all);
        options
    };
    let holder = shared().read(true).open(&wal).unwrap();
    let deleter = shared()
        .access_mode(delete)
        .custom_flags(delete_on_close)
        .open(&wal)
        .unwrap();
    drop(deleter);
    assert!(fs::File::open(&wal).is_err());
    check("deleted but held");
    drop(holder);
    assert!(!wal.exists());

    // It can also go between its opening and the checks of the open file.
    std::thread::scope(|scope| {
        let other = scope.spawn(|| {
            let mut made = 0;
            for _ in 0..3000 {
                made += usize::from(fs::write(&wal, b"wal").is_ok());
                let _ = fs::remove_file(&wal);
            }
            made
        });
        while !other.is_finished() {
            check("coming and going");
        }
        assert!(other.join().unwrap() > 1000);
    });
}

#[cfg(windows)]
#[test]
fn windows_root_reads_the_named_file_and_checks_its_native_identity() {
    use migra_platform::{
        NativeOperationId, NativePath, NativeReadRange, PlatformContext, ReadHandle, ReadOpen,
        RelativePath, RootMode, RootOpen, read_only::Directory,
    };
    use std::os::windows::ffi::OsStrExt;

    let scratch = Scratch::new();
    let file = scratch.0.join("request.json");
    fs::write(&file, b"one").unwrap();
    let context = || PlatformContext {
        operation_id: NativeOperationId(b"windows-file-id-test".to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: 16,
        max_write_bytes: 0,
        max_entries: 32,
        max_processes: 0,
    };
    let root = Directory::open(RootOpen {
        path: NativePath::Windows {
            utf16: scratch.0.as_os_str().encode_wide().collect(),
        },
        mode: RootMode::ExistingReadOnly,
        ctx: context(),
    })
    .unwrap_or_else(|cause| panic!("{:?}", cause.code));
    let request = |expected_identity| ReadOpen {
        relative: RelativePath {
            segments: vec![NativePath::Windows {
                utf16: "request.json".encode_utf16().collect(),
            }],
        },
        expected_identity,
        max_bytes: 16,
        ctx: context(),
    };
    let mut opened = root
        .read(request(None))
        .unwrap_or_else(|cause| panic!("{:?}", cause.code));
    let observed = ReadHandle::observe(&opened).unwrap_or_else(|cause| panic!("{:?}", cause.code));
    assert_eq!(
        ReadHandle::read(
            &mut opened,
            NativeReadRange {
                offset: 0,
                max_bytes: 16,
            },
        )
        .unwrap_or_else(|cause| panic!("{:?}", cause.code))
        .bytes,
        b"one"
    );
    ReadHandle::close(opened).unwrap_or_else(|cause| panic!("{:?}", cause.code));
    fs::rename(&file, scratch.0.join("former.json")).unwrap();
    fs::write(&file, b"two").unwrap();
    assert!(matches!(root.read(request(Some(observed.identity))),
        Err(cause) if cause.code == PlatformErrorCode::IdentityChanged));

    let acl = r#"
$ErrorActionPreference = 'Stop'
$file = [IO.Path]::GetFullPath('request.json')
$acl = [IO.File]::GetAccessControl($file)
$acl.SetAccessRuleProtection($true, $false)
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl.SetOwner($owner)
$acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($owner, 'FullControl', 'Allow'))
if ($env:MIGRA_FIXTURE_SHARED -eq '1') {
    $others = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    $acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new($others, 'Read', 'Allow'))
}
[IO.File]::SetAccessControl($file, $acl)
"#;
    let set_acl = |share: &str| {
        let result = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", acl])
            .current_dir(&scratch.0)
            .env("MIGRA_FIXTURE_SHARED", share)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    set_acl("0");
    let mut private = root
        .private_input(request(None))
        .unwrap_or_else(|cause| panic!("{:?}", cause.code));
    let mut bytes = [0u8; 3];
    assert_eq!(
        private
            .read_into(&mut bytes)
            .unwrap_or_else(|cause| panic!("{:?}", cause.code)),
        3
    );
    assert_eq!(&bytes, b"two");
    private
        .finish()
        .unwrap_or_else(|cause| panic!("{:?}", cause.code));
    set_acl("1");
    assert!(matches!(root.private_input(request(None)),
        Err(cause) if cause.code == PlatformErrorCode::PermissionDenied));

    let private_root = scratch.0.join("private");
    let open_private = || {
        let mut ctx = context();
        ctx.max_write_bytes = 16;
        Directory::open(RootOpen {
            path: NativePath::Windows {
                utf16: private_root.as_os_str().encode_wide().collect(),
            },
            mode: RootMode::CreatePrivateIfAbsent,
            ctx,
        })
        .unwrap_or_else(|cause| panic!("{:?}", cause.code))
    };
    let first = open_private();
    assert_eq!(first.object_key(), open_private().object_key());
    if std::env::var_os("MIGRA_EXPECT_NTFS_ARTIFACT_DURABILITY").is_some() {
        let managed =
            migra_platform::windows::catalog::ManagedDirectory::admit(open_private(), &context())
                .unwrap_or_else(|cause| {
                    panic!(
                        "private directory admission: {:?}, OS code {:?}",
                        cause.code, cause.os_code
                    )
                });
        let owner = managed.observe_owner(&context()).unwrap_or_else(|cause| {
            panic!(
                "private directory owner: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
        assert_eq!(&owner.directory, first.object_key());
        assert!(!owner.owner_sid.is_empty());
        assert!(fs::rename(&private_root, scratch.0.join("moved")).is_err());
        let durability = managed.sync_metadata(&context()).unwrap_or_else(|cause| {
            panic!(
                "directory sync: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
        assert!(matches!(
            durability,
            migra_platform::NativeDurability::Confirmed { .. }
        ));
        use migra_platform::{StageEntry, StageKind};
        let relative = |names: &[&str]| RelativePath {
            segments: names
                .iter()
                .map(|name| NativePath::Windows {
                    utf16: name.encode_utf16().collect(),
                })
                .collect(),
        };
        let mut write_context = context();
        write_context.max_write_bytes = 16;
        let mut tree = managed
            .stage_directory(write_context)
            .unwrap_or_else(|cause| {
                panic!(
                    "stage directory: {:?}, OS code {:?}",
                    cause.code, cause.os_code
                )
            });
        tree.create_entry(StageEntry {
            relative: relative(&["bin"]),
            kind: StageKind::Directory,
            private_executable: false,
        })
        .unwrap_or_else(|cause| {
            panic!(
                "stage child directory: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
        let file = relative(&["bin", "fixture"]);
        tree.create_entry(StageEntry {
            relative: relative(&["bin", "fixture"]),
            kind: StageKind::RegularFile,
            private_executable: false,
        })
        .unwrap_or_else(|cause| {
            panic!(
                "stage child file: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
        assert_eq!(
            tree.append(&file, 0, b"tree")
                .unwrap_or_else(|cause| panic!("{:?}", cause.code)),
            4
        );
        use sha2::{Digest, Sha256};
        let expected: migra_platform::Sha256Bytes = Sha256::digest(b"tree").into();
        assert_eq!(
            tree.digest_registered(&file)
                .unwrap_or_else(|cause| panic!("{:?}", cause.code)),
            expected
        );
        let synced = tree.sync().unwrap_or_else(|cause| {
            panic!("tree sync: {:?}, OS code {:?}", cause.code, cause.os_code)
        });
        assert!(matches!(
            synced,
            migra_platform::NativeDurability::Confirmed { .. }
        ));
        match managed.publish_directory(tree, relative(&["published"])) {
            migra_platform::FsMutation::Applied {
                durability: migra_platform::NativeDurability::Confirmed { .. },
                ..
            } => {}
            migra_platform::FsMutation::Rejected { error } => panic!(
                "tree publish: {:?}, OS code {:?}",
                error.code, error.os_code
            ),
            _ => panic!("tree publication durability was unconfirmed"),
        }
        assert_eq!(
            fs::read(private_root.join("published/bin/fixture")).unwrap(),
            b"tree"
        );
    }

    let subject = "ab".repeat(32);
    let mut guard_context = context();
    guard_context.max_write_bytes = 16;
    let other = open_private();
    let writer = first
        .acquire_resource_guard(&subject, true, &guard_context)
        .unwrap_or_else(|cause| {
            panic!(
                "writer guard: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
    assert!(matches!(
        other.acquire_resource_guard(&subject, false, &guard_context),
        Err(cause) if cause.code == PlatformErrorCode::Busy
    ));
    drop(writer);
    let reader = first
        .acquire_resource_guard(&subject, false, &guard_context)
        .unwrap_or_else(|cause| {
            panic!(
                "reader guard: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
    let second_reader = other
        .acquire_resource_guard(&subject, false, &context())
        .unwrap_or_else(|cause| {
            panic!(
                "second reader guard: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
    assert!(matches!(
        other.acquire_resource_guard(&subject, true, &guard_context),
        Err(cause) if cause.code == PlatformErrorCode::Busy
    ));
    drop((reader, second_reader));
    assert!(
        other
            .acquire_resource_guard(&subject, true, &guard_context)
            .is_ok()
    );

    let output = || RelativePath {
        segments: vec![NativePath::Windows {
            utf16: "result".encode_utf16().collect(),
        }],
    };
    let staged = |operation: &[u8], bytes: &[u8]| {
        use sha2::{Digest, Sha256};
        let mut ctx = context();
        ctx.operation_id = NativeOperationId(operation.to_vec());
        ctx.max_write_bytes = 16;
        let mut stage = first
            .stage_file(ctx)
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        assert_eq!(
            stage
                .append(0, bytes)
                .unwrap_or_else(|cause| panic!("{:?}", cause.code)),
            bytes.len() as u64
        );
        stage
            .sync_verified(&Sha256::digest(bytes).into())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        stage
    };
    use migra_platform::{FsMutation, NativeDurability};
    match staged(b"original-output", b"original").publish(&first, output()) {
        FsMutation::Applied {
            durability: NativeDurability::Confirmed { profile_id },
            ..
        } => assert_eq!(profile_id, b"windows-ntfs-write-through"),
        FsMutation::Applied {
            durability: NativeDurability::Unknown { .. },
            ..
        } if std::env::var_os("MIGRA_EXPECT_NTFS_ARTIFACT_DURABILITY").is_none() => {}
        FsMutation::Rejected { error } => {
            panic!(
                "publish rejected: {:?}, OS code {:?}",
                error.code, error.os_code
            )
        }
        FsMutation::Unknown { phase, .. } => panic!("publish outcome unknown at {phase:?}"),
        _ => panic!("publish did not preserve the expected durability state"),
    }
    match staged(b"conflicting-output", b"conflict").publish(&first, output()) {
        FsMutation::Rejected { error } => {
            assert_eq!(
                error.code,
                PlatformErrorCode::AlreadyExists,
                "OS code {:?}",
                error.os_code
            );
        }
        _ => panic!("publish did not reject an existing destination"),
    }
    assert_eq!(fs::read(private_root.join("result")).unwrap(), b"original");

    if std::env::var_os("MIGRA_EXPECT_NTFS_ARTIFACT_DURABILITY").is_some() {
        let source = migra_platform::windows::source::SourceDirectory::admit(root, &context())
            .unwrap_or_else(|cause| {
                panic!("source root: {:?}, OS code {:?}", cause.code, cause.os_code)
            });
        let path = || request(None).relative;
        let observe = |scope: &[u8]| {
            let file = source
                .read(path(), 16, context())
                .unwrap_or_else(|cause| panic!("source open: {:?}", cause.code));
            let digest = file
                .digest()
                .unwrap_or_else(|cause| panic!("source digest: {:?}", cause.code));
            file.observe(scope, digest)
                .unwrap_or_else(|cause| panic!("source observation: {:?}", cause.code))
        };
        let one = observe(b"one");
        let two = observe(b"two");
        assert_eq!(one.object_identity, two.object_identity);
        assert_ne!(one.revision, two.revision);
        fs::rename(&file, scratch.0.join("before.json")).unwrap();
        fs::write(&file, b"two").unwrap();
        assert_ne!(observe(b"one").object_identity, one.object_identity);

        use migra_platform::windows::source::{SourceExpected, SourcePublishRequest};
        use sha2::{Digest, Sha256};
        let write = || PlatformContext {
            operation_id: NativeOperationId(b"source-replacement".to_vec()),
            max_read_bytes: 128,
            max_write_bytes: 32,
            ..context()
        };
        let files =
            migra_platform::windows::source::SourceDirectory::admit(open_private(), &write())
                .unwrap_or_else(|cause| panic!("writable source root: {:?}", cause.code));
        let guards =
            migra_platform::windows::catalog::ManagedDirectory::admit(open_private(), &write())
                .unwrap_or_else(|cause| panic!("source guards: {:?}", cause.code));
        let guard = files
            .acquire_writer(&guards, &write())
            .unwrap_or_else(|cause| panic!("source writer: {:?}", cause.code));
        let original: migra_platform::Sha256Bytes = Sha256::digest(b"original").into();
        let source = files
            .read(output(), 16, write())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        let previous = source
            .observe(b"fixture", original)
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        drop(source);
        let mut stage = files.stage_owned_file(write()).unwrap_or_else(|cause| {
            panic!(
                "source stage: {:?}, OS code {:?}",
                cause.code, cause.os_code
            )
        });
        assert_eq!(
            stage
                .append(0, b"replaced")
                .unwrap_or_else(|cause| panic!("{:?}", cause.code)),
            8
        );
        let replacement: migra_platform::Sha256Bytes = Sha256::digest(b"replaced").into();
        match files.compare_publish(
            stage,
            &guard,
            SourcePublishRequest {
                relative: output(),
                root_scope: b"fixture",
                expected: SourceExpected::Exact {
                    revision: previous.revision,
                },
                expected_sha256: replacement,
                ctx: write(),
            },
        ) {
            FsMutation::Applied {
                value,
                durability: NativeDurability::Confirmed { .. },
            } => {
                assert_ne!(value.observation.object_identity, previous.object_identity);
            }
            FsMutation::Rejected { error } => {
                panic!(
                    "source replacement rejected: {:?}, OS code {:?}",
                    error.code, error.os_code
                );
            }
            _ => panic!("source replacement outcome not confirmed"),
        }
        assert_eq!(fs::read(private_root.join("result")).unwrap(), b"replaced");
        let mut before = files
            .retained_beforeimage(&guard, previous.object_identity, original, 8, write())
            .unwrap_or_else(|cause| {
                panic!("beforeimage: {:?}, OS code {:?}", cause.code, cause.os_code)
            });
        assert_eq!(
            before
                .read_chunk(NativeReadRange {
                    offset: 0,
                    max_bytes: 8
                })
                .unwrap_or_else(|cause| panic!("{:?}", cause.code))
                .bytes,
            b"original"
        );
    }
}
