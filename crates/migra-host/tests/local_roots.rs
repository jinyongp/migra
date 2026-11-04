//! Real filesystem fixtures: typechecked during implementation; execution is
//! reserved for the final integration group.
#![cfg(target_os = "linux")]
use migra_host::local_roots::*;
use migra_platform::{NativeOperationId, NativePath, PlatformContext, PlatformErrorCode, unix};
use std::{
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

struct Fixture {
    path: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "migra-local-roots-{}-{}-{}",
            std::process::id(),
            unix::monotonic_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        fs::create_dir(path.join("worktree-a")).unwrap();
        fs::create_dir(path.join("worktree-b")).unwrap();
        Self { path }
    }
    fn open(
        &self,
        tree: &str,
        mode: LocalRootMode,
    ) -> Result<RegisteredLocalRoots, LocalRootFailure> {
        RegisteredLocalRoots::open(
            native_path(&self.path.join(tree)),
            native_path(&self.path.join("state")),
            mode,
            &context(),
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
fn native_path(path: &Path) -> NativePath {
    NativePath::Unix {
        bytes: path.as_os_str().as_bytes().to_vec(),
    }
}
fn context() -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(b"local-root-fixture".to_vec()),
        deadline_monotonic_ns: Some(unix::monotonic_ns() + 5_000_000_000),
        max_read_bytes: 1_048_576,
        max_write_bytes: 1_048_576,
        max_entries: 128,
        max_processes: 0,
    }
}
#[test]
fn existing_registration_does_not_create_a_missing_state_root() {
    let fixture = Fixture::new();
    let failure = match fixture.open("worktree-a", LocalRootMode::Existing) {
        Err(failure) => failure,
        Ok(_) => panic!("missing state root accepted"),
    };
    assert!(matches!(failure.stage, LocalRootStage::StateOpen));
    assert!(!failure.state_creation_attempted);
    assert!(
        matches!(failure.original, LocalRootCause::Native(error) if error.code == PlatformErrorCode::Missing && !error.may_have_mutated)
    );
    assert!(!fixture.path.join("state").exists());
}

#[test]
fn readonly_registration_never_creates_state_or_grants_directory_writes() {
    let fixture = Fixture::new();
    let failure = match fixture.open("worktree-a", LocalRootMode::ReadOnly) {
        Ok(_) => panic!("missing state root"),
        Err(failure) => failure,
    };
    assert!(!failure.state_creation_attempted);
    assert!(!fixture.path.join("state").exists());
    let initialized = fixture
        .open("worktree-a", LocalRootMode::Initialize)
        .unwrap_or_else(|_| panic!("initialize roots"));
    let host = initialized.host_id().clone();
    drop(initialized);
    let readonly = fixture
        .open("worktree-a", LocalRootMode::ReadOnly)
        .unwrap_or_else(|_| panic!("readonly roots"));
    assert_eq!(readonly.host_id(), &host);
    assert!(
        !readonly
            .state()
            .observe_owner(&context())
            .unwrap_or_else(|_| panic!("actual readonly owner"))
            .writable_handle
    );
    let attempted = readonly.state().open_private_child(
        "forbidden-child",
        migra_platform::RootMode::CreatePrivateIfAbsent,
        &context(),
    );
    assert!(attempted.is_err());
    assert!(!fixture.path.join("state/forbidden-child").exists());
}
#[test]
fn explicit_initialization_reopens_same_host_and_distinguishes_worktrees() {
    let fixture = Fixture::new();
    let a = fixture
        .open("worktree-a", LocalRootMode::Initialize)
        .unwrap_or_else(|_| panic!("supported native roots required"));
    assert_eq!(
        fs::metadata(fixture.path.join("state"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let again = fixture
        .open("worktree-a", LocalRootMode::Existing)
        .unwrap_or_else(|_| panic!("reopen"));
    let b = fixture
        .open("worktree-b", LocalRootMode::Existing)
        .unwrap_or_else(|_| panic!("second worktree"));
    assert_eq!(a.host_id(), again.host_id());
    assert_eq!(a.source_id(), again.source_id());
    assert_eq!(a.worktree_id(), again.worktree_id());
    assert_ne!(a.worktree_id().as_str(), a.source_id().as_str());
    assert_eq!(a.host_id(), b.host_id());
    assert_ne!(a.source_id(), b.source_id());
    assert_ne!(a.worktree_id(), b.worktree_id());
}
#[test]
fn failed_source_admission_precedes_state_creation_and_permissions_are_never_repaired() {
    let fixture = Fixture::new();
    let failure = match fixture.open("missing-worktree", LocalRootMode::Initialize) {
        Err(failure) => failure,
        Ok(_) => panic!("source created implicitly"),
    };
    assert!(!failure.state_creation_attempted);
    assert!(!fixture.path.join("state").exists());
    let registered = fixture
        .open("worktree-a", LocalRootMode::Initialize)
        .unwrap_or_else(|_| panic!("initialize"));
    drop(registered);
    fs::set_permissions(
        fixture.path.join("state"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(fixture.open("worktree-a", LocalRootMode::Existing).is_err());
    assert_eq!(
        fs::metadata(fixture.path.join("state"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}
