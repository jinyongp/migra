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
