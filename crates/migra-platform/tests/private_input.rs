//! Native private-input fixtures, reserved for final grouped integration checks.
#![cfg(any(target_os = "linux", target_os = "macos"))]
use migra_platform::{unix::Directory, *};
use std::{
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "migra-private-input-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::write(path.join("credential"), b"value").unwrap();
        fs::set_permissions(path.join("credential"), fs::Permissions::from_mode(0o600)).unwrap();
        Self(path.canonicalize().unwrap())
    }
    fn root(&self) -> Directory {
        Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: self.0.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadOnly,
            ctx: ctx(5),
        })
        .unwrap_or_else(|cause| panic!("open fixture root: {:?}", cause.code))
    }
}

#[cfg(target_os = "macos")]
#[test]
fn extended_acl_cannot_grant_access_to_an_owner_only_credential() {
    let scratch = Scratch::new();
    let root = scratch.root();
    let path = scratch.0.join("credential");
    let mut reader = root
        .private_input(request(5))
        .unwrap_or_else(|_| panic!("private read"));
    reader
        .read_into(&mut [0u8; 5])
        .unwrap_or_else(|_| panic!("capture complete input"));
    assert!(
        std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read"])
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        matches!(root.private_input(request(5)), Err(e) if e.code == PlatformErrorCode::PermissionDenied)
    );
    assert!(
        matches!(reader.finish(), Err(e) if matches!(e.code, PlatformErrorCode::PermissionDenied | PlatformErrorCode::IdentityChanged))
    );
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn ctx(maximum: u64) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(vec![1]),
        deadline_monotonic_ns: None,
        max_read_bytes: maximum,
        max_write_bytes: 0,
        max_entries: 32,
        max_processes: 0,
    }
}
fn request(maximum: u64) -> ReadOpen<migra_platform::unix::Identity> {
    ReadOpen {
        relative: RelativePath {
            segments: vec![NativePath::Unix {
                bytes: b"credential".to_vec(),
            }],
        },
        expected_identity: None,
        max_bytes: maximum,
        ctx: ctx(maximum),
    }
}
#[test]
fn owner_only_credential_reads_directly_into_the_callers_buffer_and_requires_complete_capture() {
    let scratch = Scratch::new();
    let root = scratch.root();
    let mut reader = root
        .private_input(request(5))
        .unwrap_or_else(|_| panic!("private read"));
    assert_eq!(reader.byte_length(), 5);
    let mut bytes = [0u8; 5];
    let mut position = 0;
    while position < bytes.len() {
        position += reader
            .read_into(&mut bytes[position..])
            .unwrap_or_else(|_| panic!("read into protected destination"));
    }
    let observation = reader
        .finish()
        .unwrap_or_else(|_| panic!("finish complete source"));
    assert_eq!(&bytes, b"value");
    assert_eq!(observation.byte_length, 5);
    assert_eq!(observation.mode, 0o600);
    let reader = root
        .private_input(request(5))
        .unwrap_or_else(|_| panic!("second private read"));
    assert!(matches!(reader.finish(), Err(e) if e.code == PlatformErrorCode::Corrupt));
    assert!(
        matches!(root.private_input(request(4)), Err(e) if e.code == PlatformErrorCode::BudgetExceeded)
    );
}
#[test]
fn public_permissions_hardlinks_and_changes_during_capture_never_issue_private_observations() {
    let scratch = Scratch::new();
    let root = scratch.root();
    fs::set_permissions(
        scratch.0.join("credential"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(
        matches!(root.private_input(request(5)), Err(e) if e.code == PlatformErrorCode::PermissionDenied)
    );
    fs::set_permissions(
        scratch.0.join("credential"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::hard_link(scratch.0.join("credential"), scratch.0.join("alias")).unwrap();
    assert!(
        matches!(root.private_input(request(5)), Err(e) if e.code == PlatformErrorCode::Unsupported)
    );
    fs::remove_file(scratch.0.join("alias")).unwrap();
    let mut reader = root
        .private_input(request(5))
        .unwrap_or_else(|_| panic!("private read"));
    reader
        .read_into(&mut [0u8; 5])
        .unwrap_or_else(|_| panic!("read"));
    fs::write(scratch.0.join("credential"), b"changed-length").unwrap();
    assert!(matches!(reader.finish(), Err(e) if e.code == PlatformErrorCode::IdentityChanged));
}
