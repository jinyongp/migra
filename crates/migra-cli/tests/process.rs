//! Actual process/native-file journeys. Intentionally reserved for the final
//! integration batch; library tests cover the cheaper schema/format matrix.
#![cfg(target_os = "linux")]
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Project(PathBuf);
impl Project {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("migra-cli-{}-{unique}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(directory: &Path, arguments: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_migra"))
        .current_dir(directory)
        .args(arguments)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("migra process exceeded its test deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    child.wait_with_output().unwrap()
}
#[test]
fn document_check_reads_real_file_reports_common_json_and_preserves_source_bytes() {
    let project = Project::new();
    let source = include_bytes!("../../migra-authoring/fixtures/project.toml");
    let path = project.0.join("migra.toml");
    fs::write(&path, source).unwrap();
    let output = run(
        &project.0,
        &[
            "document",
            "check",
            "--source-file",
            "migra.toml",
            "--output",
            "json",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["command"], serde_json::json!(["document", "check"]));
    assert_eq!(result["data"]["kind"], "migra.project");
    assert_eq!(result["data"]["locked"], false);
    assert!(
        result["data"]["source_revision"]
            .as_str()
            .unwrap()
            .starts_with("source:")
    );
    assert_eq!(fs::read(path).unwrap(), source);
    assert_eq!(fs::read_dir(&project.0).unwrap().count(), 1);
}
#[test]
fn schema_error_is_input_failure_and_a_symlink_is_not_followed_as_a_source() {
    let project = Project::new();
    fs::write(
        project.0.join("invalid.toml"),
        b"kind='migra.project'\nproject_id=7\n",
    )
    .unwrap();
    let output = run(
        &project.0,
        &[
            "document",
            "check",
            "--source-file",
            "invalid.toml",
            "--output",
            "json",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["effect_status"], "none");
    assert!(result["data"].is_null());
    assert!(!result["diagnostics"].as_array().unwrap().is_empty());
    let private = Project::new();
    fs::write(
        private.0.join("secret.toml"),
        include_bytes!("../../migra-authoring/fixtures/project.toml"),
    )
    .unwrap();
    std::os::unix::fs::symlink(private.0.join("secret.toml"), project.0.join("linked.toml"))
        .unwrap();
    let output = run(
        &project.0,
        &[
            "document",
            "check",
            "--source-file",
            "linked.toml",
            "--output",
            "json",
        ],
    );
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("secret.toml"));
}

#[test]
fn document_format_returns_source_and_check_is_a_read_only_exit_five_gate() {
    let project = Project::new();
    let source = b"# retained comment\nkind='migra.values'\ndsl_version=1\n[values]\n";
    let path = project.0.join("values.toml");
    fs::write(&path, source).unwrap();
    let output = run(
        &project.0,
        &[
            "document",
            "format",
            "--source-file",
            "values.toml",
            "--output",
            "text",
        ],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    assert!(String::from_utf8_lossy(&output.stdout).contains("# retained comment"));
    assert_ne!(output.stdout, source);
    assert_eq!(fs::read(&path).unwrap(), source);
    let check = run(
        &project.0,
        &[
            "document",
            "format",
            "--source-file",
            "values.toml",
            "--check",
            "--output",
            "json",
        ],
    );
    assert_eq!(check.status.code(), Some(5));
    let result: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(result["data"]["changed"], true);
    assert_eq!(result["effect_status"], "none");
    assert_eq!(fs::read(&path).unwrap(), source);
}
