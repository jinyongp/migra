use std::{env, path::Path, process::Command};

fn watch(path: &str) {
    let path = Path::new(path);
    let path = if path.exists() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    println!("cargo::rerun-if-changed={}", path.display());
}

fn git(arguments: &[&str]) -> Option<String> {
    let result = Command::new("git").args(arguments).output().ok()?;
    result
        .status
        .success()
        .then(|| String::from_utf8(result.stdout).ok())?
        .map(|value| value.trim().to_owned())
}
fn main() {
    println!("cargo::rustc-check-cfg=cfg(migra_native_local)");
    let target_os = env::var("CARGO_CFG_TARGET_OS");
    if env::var_os("CARGO_FEATURE_NATIVE_LOCAL").is_some()
        && matches!(target_os.as_deref(), Ok("linux" | "macos" | "windows"))
    {
        println!("cargo::rustc-cfg=migra_native_local");
    }
    if target_os.as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        // Native dispatch constructs larger async frames than the default
        // Windows main stack. Match the 8 MiB reserve used on our Unix runners.
        println!("cargo::rustc-link-arg-bin=migra=/STACK:8388608");
    }
    println!("cargo::rerun-if-env-changed=MIGRA_SOURCE_COMMIT");
    println!(
        "cargo::rustc-env=MIGRA_BUILD_TARGET={}",
        env::var("TARGET").expect("Cargo target")
    );
    println!(
        "cargo::rustc-env=MIGRA_BUILD_PROFILE={}",
        env::var("PROFILE").expect("Cargo profile")
    );
    let commit = env::var("MIGRA_SOURCE_COMMIT")
        .ok()
        .or_else(|| git(&["rev-parse", "--verify", "HEAD"]));
    let commit = commit.filter(|value| {
        matches!(value.len(), 40 | 64)
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    println!(
        "cargo::rustc-env=MIGRA_BUILD_COMMIT={}",
        commit.as_deref().unwrap_or("unavailable")
    );
    // This records a base commit, not a clean/source-tree attestation. Git
    // identity can change without a Rust edit (e.g. an empty commit).
    if let Some(directory) = git(&["rev-parse", "--absolute-git-dir"]) {
        watch(&format!("{directory}/HEAD"));
        if let Some(path) = git(&["rev-parse", "--git-path", "packed-refs"]) {
            watch(&path);
        }
        if let Some(reference) = git(&["symbolic-ref", "-q", "HEAD"])
            && let Some(path) = git(&["rev-parse", "--git-path", &reference])
        {
            watch(&path);
        }
    }
    println!("cargo::rerun-if-changed=src");
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=../../Cargo.lock");
}
