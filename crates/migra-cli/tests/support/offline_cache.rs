//! Fixture-only cache for independently signed release data.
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
const TARGET: &str = "x86_64-unknown-linux-gnu";
#[cfg(target_arch = "aarch64")]
const TARGET: &str = "aarch64-unknown-linux-gnu";

pub(crate) const NATIVE_TARGET: &str = TARGET;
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
    let trust = state.join("release-trust");
    let trust_version = trust.join(VERSION);
    let cache = state.join("release-cache");
    let version = cache.join(VERSION);
    for path in [&trust, &trust_version, &cache, &version] {
        private_dir(path);
    }
    let root = serde_json::to_vec(&fixture["trusted_root"]).unwrap();
    let root_reference = blob(&root);
    private_file(
        &trust.join(format!("{}.json", &root_reference.digest.0[7..])),
        &root,
    );
    let manifest = canonical_json("migra/release/1/jcs-rfc8785-v1", &fixture["manifest"]).unwrap();
    let manifest_ref = w::ArtifactRef {
        kind: "migra.release".into(),
        format_revision: 1,
        digest: manifest.digest,
        byte_length: w::UInt64Decimal(manifest.bytes.len().to_string()),
    };
    let platform = &fixture["manifest"]["platforms"][0];
    let source = &fixture["manifest"]["source"];
    let profile = migra_release::offline_verifier_profile();
    let clock = "2025-06-03T00:00:00Z";
    let revocation = canonical_json(
        "migra/revocation/1/jcs-rfc8785-v1",
        &json!({
            "kind":"migra.revocation", "format_revision":1, "as_of":clock, "revoked":[]
        }),
    )
    .unwrap();
    private_file(&trust_version.join("revocation.json"), &revocation.bytes);
    private_file(&trust_version.join("policy.json"), &serde_json::to_vec(&json!({
        "trust": {
            "policy_id":"test-policy", "revision":"trusted-fixture", "digest":sha256(b"fixture policy"),
            "allowed_signers":[{"subject":fixture["signer"],"issuer":fixture["issuer"]}],
            "allowed_sources":[{"repository":source["repository"],"workflow_path":source["workflow_path"],"workflow_ref":{"type":"exact","ref":"refs/tags/v1.2.3","commit":source["workflow_commit"]}}],
            "roots":[root_reference], "accepted_verifier":profile,
            "revocation":{"type":"offline_snapshot","as_of":clock,"evidence":{"kind":"migra.revocation","format_revision":1,"digest":revocation.digest,"byte_length":revocation.bytes.len().to_string()}}
        },
        "target":NATIVE_TARGET, "support_policy":fixture["manifest"]["support_policy"], "native_results":[platform["native_conformance"]],
        "installer_digest":platform["installer"]["blob"]["digest"], "builder":fixture["build"]["builder"],
        "build_type":fixture["build"]["build_type"], "external_parameters":fixture["build"]["external_parameters"]
    })).unwrap());
    let signature = serde_json::to_vec(&fixture["signature"]).unwrap();
    let statement = fixture["statement"].as_str().unwrap().as_bytes().to_vec();
    let provenance = serde_json::to_vec(&fixture["provenance_bundle"]).unwrap();
    let files = fixture["assets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|asset| asset.as_str().unwrap().as_bytes())
        .chain([
            signature.as_slice(),
            statement.as_slice(),
            provenance.as_slice(),
        ]);
    let assets = files
        .enumerate()
        .map(|(index, bytes)| {
            let path = format!("asset-{index}");
            private_file(&version.join(&path), bytes);
            json!({"path":path,"role":"other_evidence","blob":blob(bytes)})
        })
        .collect::<Vec<_>>();
    private_file(&version.join("bundle.json"), &serde_json::to_vec(&json!({
        "kind":"migra.install_bundle", "format_revision":1, "targets":[TARGET], "assets":assets,
        "verifier_profile":profile,"minimum_installer":VERSION,"release_manifest":fixture["manifest"],
        "release_evidence":{"manifest_ref":manifest_ref,
            "signatures":[{"subject":manifest_ref.digest, "sigstore_bundle":blob(&signature)}],
            "provenance":[{"subject":manifest_ref.digest, "statement":blob(&statement), "signature_bundle":blob(&provenance)}],
            "native_results":[{"target":TARGET,"evidence":platform["native_conformance"]}]
        }
    })).unwrap());
    RuntimeRequirement {
        release_manifest: manifest_ref,
        executable_digest: serde_json::from_value(platform["members"][0]["blob"]["digest"].clone())
            .unwrap(),
        native_target: TARGET.into(),
    }
}
