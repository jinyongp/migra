//! Native process fixtures. Authored/typechecked during implementation; execution
//! belongs to the final grouped native integration verification.
#![cfg(target_os = "linux")]
use migra_platform::{
    unix::{
        Directory,
        process::{self, LaunchRequest},
    },
    *,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "migra-sealed-process-{}-{}-{}",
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
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn ctx(bytes: u64) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(b"native-process-fixture".to_vec()),
        deadline_monotonic_ns: Some(migra_platform::unix::monotonic_ns() + 5_000_000_000),
        max_read_bytes: bytes,
        max_write_bytes: bytes,
        max_entries: 32,
        max_processes: 1,
    }
}
fn launch(scratch: &Scratch, mode: &str) -> LaunchRequest {
    let binary = fs::read(std::env::current_exe().unwrap()).unwrap();
    fs::write(scratch.0.join("program"), &binary).unwrap();
    let root = Directory::open(RootOpen {
        path: NativePath::Unix {
            bytes: scratch.0.as_os_str().as_bytes().to_vec(),
        },
        mode: RootMode::ExistingReadOnly,
        ctx: ctx(binary.len() as u64),
    })
    .unwrap_or_else(|_| panic!("open fixture root"));
    let executable = root
        .seal_executable(ExecutableOpen {
            relative: RelativePath {
                segments: vec![NativePath::Unix {
                    bytes: b"program".to_vec(),
                }],
            },
            expected_sha256: Sha256::digest(&binary).into(),
            expected_length: binary.len() as u64,
            ctx: ctx(binary.len() as u64),
        })
        .unwrap_or_else(|_| panic!("seal fixture executable"));
    // An in-place modification after admission must not change the executed image.
    fs::write(scratch.0.join("program"), b"replaced original bytes").unwrap();
    LaunchRequest {
        executable,
        cwd: root,
        argv: vec![
            "--exact".into(),
            "native_child_entry".into(),
            "--nocapture".into(),
        ],
        environment: BTreeMap::from([
            ("MIGRA_FIXTURE_MODE".into(), mode.into()),
            ("MIGRA_FIXTURE_CWD".into(), scratch.0.as_os_str().to_owned()),
        ]),
        ctx: ctx(65536),
    }
}
#[test]
fn native_child_entry() {
    let Some(mode) = std::env::var_os("MIGRA_FIXTURE_MODE") else {
        return;
    };
    assert!(std::env::var_os("HOME").is_none());
    assert!(std::env::var_os("PATH").is_none());
    assert_eq!(
        std::env::current_dir().unwrap().as_os_str(),
        std::env::var_os("MIGRA_FIXTURE_CWD").unwrap()
    );
    if mode == "conversation" {
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input).unwrap();
        assert_eq!(input, b"first\nsecond\n");
    } else {
        assert_eq!(std::io::stdin().read(&mut [0u8; 1]).unwrap(), 0);
    }
    println!("sealed 실행 확인");
    std::io::stdout().flush().unwrap();
    if mode == "wait-for-signal" {
        std::thread::sleep(std::time::Duration::from_secs(20));
    }
}

#[test]
fn conversation_input_is_single_owner_and_cumulatively_bounded() {
    let scratch = Scratch::new();
    let SpawnResult::Spawned { mut child, .. } =
        process::spawn_conversation(launch(&scratch, "conversation"))
    else {
        panic!("conversation child not observed");
    };
    let context = ctx(13);
    let mut input = child
        .take_stdin(&context)
        .unwrap_or_else(|_| panic!("stdin capability"));
    assert!(
        matches!(child.take_stdin(&context), Err(error) if error.code == PlatformErrorCode::Missing)
    );
    assert_eq!(
        input
            .write(b"first\n", &context)
            .unwrap_or_else(|_| panic!("write first frame")),
        6
    );
    assert!(
        matches!(input.write(b"invalid\n", &context), Err(error) if error.code == PlatformErrorCode::BudgetExceeded)
    );
    assert_eq!(
        input
            .write(b"second\n", &context)
            .unwrap_or_else(|_| panic!("write second frame")),
        7
    );
    drop(input);
    assert_eq!(
        child
            .wait(&context)
            .unwrap_or_else(|_| panic!("wait for the conversation")),
        WaitResult::Exited { code: 0 }
    );
}
#[test]
fn exact_sealed_image_runs_after_original_source_changes_without_ambient_environment() {
    let scratch = Scratch::new();
    let SpawnResult::Spawned {
        mut child,
        observation,
    } = process::spawn(launch(&scratch, "exit"))
    else {
        panic!("native launch not observed");
    };
    assert!(!observation.process_identity.is_empty());
    let mut output = child
        .take_pipe(PipeName::Stdout, &ctx(65536))
        .unwrap_or_else(|_| panic!("stdout capability"));
    assert_eq!(
        child.wait(&ctx(65536)).unwrap_or_else(|_| panic!("wait")),
        WaitResult::Exited { code: 0 }
    );
    let mut collected = Vec::new();
    loop {
        let part = output
            .read(4096, &ctx(65536))
            .unwrap_or_else(|_| panic!("read output"));
        collected.extend(part.bytes);
        if part.end {
            break;
        }
    }
    assert!(
        String::from_utf8(collected)
            .unwrap()
            .contains("sealed 실행 확인")
    );
    assert_eq!(
        child.close(&ctx(65536)).unwrap_or_else(|_| panic!("close")),
        WaitResult::Exited { code: 0 }
    );
}
#[test]
fn pidfd_signal_is_a_request_and_original_child_exit_is_observed_separately() {
    let scratch = Scratch::new();
    let SpawnResult::Spawned { mut child, .. } =
        process::spawn(launch(&scratch, "wait-for-signal"))
    else {
        panic!("native launch not observed");
    };
    assert!(child.supports_stop());
    assert!(matches!(
        child.request_stop(StopRequest {
            kind: StopKind::Terminate,
            ctx: ctx(65536)
        }),
        StopResult::Requested
    ));
    assert_eq!(
        child
            .wait(&ctx(65536))
            .unwrap_or_else(|_| panic!("observe signal")),
        WaitResult::Signaled { signal: 15 }
    );
    assert!(matches!(
        child.request_stop(StopRequest {
            kind: StopKind::Kill,
            ctx: ctx(65536)
        }),
        StopResult::AlreadyExited {
            status: WaitResult::Signaled { signal: 15 }
        }
    ));
}
