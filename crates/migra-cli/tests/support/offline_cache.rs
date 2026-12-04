//! Fixture-only cache with an independently retained release digest.
use migra_contracts::{
    self as w,
    codec::{canonical_json, sha256},
    storage::RuntimeRequirement,
};
use serde_json::{Value, json};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{fs, path::Path};

const VERSION: &str = "1.2.3";
pub(crate) const NATIVE_TARGET: &str = env!("MIGRA_BUILD_TARGET");

fn blob(bytes: &[u8]) -> w::BlobRef {
    w::BlobRef {
        digest: sha256(bytes),
        byte_length: w::UInt64Decimal(bytes.len().to_string()),
    }
}

pub(super) fn private_dir(path: &Path) {
    #[cfg(unix)]
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    #[cfg(windows)]
    {
        use migra_platform::{
            NativeOperationId, PlatformContext, RootMode, RootOpen, local::Directory,
            paths::native_path,
        };
        Directory::open(RootOpen {
            path: native_path(path.as_os_str()),
            mode: RootMode::CreatePrivateIfAbsent,
            ctx: PlatformContext {
                operation_id: NativeOperationId(b"offline-cache-fixture".to_vec()),
                deadline_monotonic_ns: None,
                max_read_bytes: 0,
                max_write_bytes: 1,
                max_entries: 128,
                max_processes: 0,
            },
        })
        .unwrap_or_else(|error| {
            panic!(
                "offline fixture directory: {:?} {:?}",
                error.code, error.os_code
            )
        });
    }
}

#[cfg(unix)]
pub(super) fn private_file(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    options.mode(0o600);
    options.open(path).unwrap().write_all(bytes).unwrap();
}

#[cfg(windows)]
pub(super) fn private_file(path: &Path, bytes: &[u8]) {
    use migra_platform::{
        FsMutation, NativeDurability, NativeOperationId, PlatformContext, RelativePath, RootMode,
        RootOpen, local::Directory, paths::native_path,
    };
    let file = path.file_name().expect("fixture filename");
    let context = || PlatformContext {
        operation_id: NativeOperationId(file.to_string_lossy().as_bytes().to_vec()),
        deadline_monotonic_ns: None,
        max_read_bytes: bytes.len().max(1) as u64,
        max_write_bytes: bytes.len().max(1) as u64,
        max_entries: 128,
        max_processes: 0,
    };
    let native_ok = |error: migra_platform::PlatformError| -> ! {
        panic!("private fixture file: {:?} {:?}", error.code, error.os_code)
    };
    let directory = Directory::open(RootOpen {
        path: native_path(path.parent().expect("fixture parent").as_os_str()),
        mode: RootMode::ExistingReadWrite,
        ctx: context(),
    })
    .unwrap_or_else(|error| native_ok(error));
    let mut stage = directory
        .stage_file(context())
        .unwrap_or_else(|error| native_ok(error));
    stage
        .append(0, bytes)
        .unwrap_or_else(|error| native_ok(error));
    let digest = w::raw_core::blob(&blob(bytes)).expect("fixture digest");
    stage
        .sync_verified(digest.digest.bytes())
        .unwrap_or_else(|error| native_ok(error));
    match stage.publish(
        &directory,
        RelativePath {
            segments: vec![native_path(file)],
        },
    ) {
        FsMutation::Applied {
            durability: NativeDurability::Confirmed { .. },
            ..
        } => {}
        FsMutation::Rejected { error } => native_ok(error),
        _ => panic!("fixture file publication was not confirmed"),
    }
}

pub(crate) fn cache(state: &Path, fixture: &Value) -> RuntimeRequirement {
    let pins = state.join("release-pins");
    let pin_version = pins.join(VERSION);
    let cache = state.join("release-cache");
    let version = cache.join(VERSION);
    for path in [&pins, &pin_version, &cache, &version] {
        private_dir(path);
    }
    let mut manifest = fixture["manifest"].clone();
    manifest["platforms"][0]["target"] = json!(NATIVE_TARGET);
    #[cfg(windows)]
    {
        let platform = &mut manifest["platforms"][0];
        let members = platform["members"].as_array_mut().expect("fixture members");
        members[0]["path"] = json!("migra.exe");
        members.push(json!({
            "path": "migra-selector.exe", "role": "selector", "blob": blob(b"fixture selector"),
            "executable": true,
        }));
        platform["executable_member"] = json!("migra.exe");
        platform["selector_member"] = json!("migra-selector.exe");
    }
    let canonical = canonical_json("migra/release/1/jcs-rfc8785-v1", &manifest).unwrap();
    let manifest_ref = w::ArtifactRef {
        kind: "migra.release".into(),
        format_revision: 1,
        digest: canonical.digest,
        byte_length: w::UInt64Decimal(canonical.bytes.len().to_string()),
    };
    let assets = fixture["assets"]
        .as_array()
        .unwrap()
        .iter()
        .zip(["archive", "installer", "sbom"])
        .map(|(asset, role)| {
            let bytes = asset.as_str().unwrap().as_bytes();
            private_file(&version.join(role), bytes);
            json!({"path":role,"role":role,"blob":blob(bytes)})
        })
        .collect::<Vec<_>>();
    let bundle = serde_json::to_vec(&json!({
        "kind":"migra.install_bundle", "format_revision":2, "targets":[NATIVE_TARGET], "assets":assets,
        "minimum_installer":VERSION,"release_manifest":manifest,"manifest_ref":manifest_ref,
    }))
    .unwrap();
    private_file(&version.join("bundle.json"), &bundle);
    private_file(
        &pin_version.join("bundle.sha256"),
        sha256(&bundle).0.as_bytes(),
    );
    RuntimeRequirement {
        release_manifest: manifest_ref,
        executable_digest: serde_json::from_value(
            manifest["platforms"][0]["members"][0]["blob"]["digest"].clone(),
        )
        .unwrap(),
        native_target: NATIVE_TARGET.into(),
    }
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn for_executable(
    state: &Path,
    executable: &Path,
    profiles: Value,
) -> RuntimeRequirement {
    let mut fixture: Value = serde_json::from_str(include_str!(
        "../../../migra-release/fixtures/offline-release.json"
    ))
    .unwrap();
    fixture["manifest"]["profiles"] = profiles;
    fixture["manifest"]["platforms"][0]["members"][0]["blob"] =
        serde_json::to_value(blob(&fs::read(executable).unwrap())).unwrap();
    cache(state, &fixture)
}
