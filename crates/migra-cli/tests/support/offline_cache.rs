//! Fixture-only cache with an independently retained release digest.
use migra_contracts::{
    self as w,
    codec::{canonical_json, sha256},
    storage::RuntimeRequirement,
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

const VERSION: &str = "1.2.3";
#[cfg(target_arch = "x86_64")]
pub(crate) const NATIVE_TARGET: &str = "x86_64-unknown-linux-gnu";
#[cfg(target_arch = "aarch64")]
pub(crate) const NATIVE_TARGET: &str = "aarch64-unknown-linux-gnu";

fn blob(bytes: &[u8]) -> w::BlobRef {
    w::BlobRef {
        digest: sha256(bytes),
        byte_length: w::UInt64Decimal(bytes.len().to_string()),
    }
}

fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn private_file(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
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
