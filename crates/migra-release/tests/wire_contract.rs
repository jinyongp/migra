//! Synthetic consumer expectations. These checks do not verify cryptography or OS behavior.
use migra_contracts::release::*;
use schemars::JsonSchema;
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn conforms<T: JsonSchema>(value: &Value) -> bool {
    let schema = schemars::schema_for!(T);
    jsonschema::validator_for(&schema.to_value())
        .expect("local schema")
        .is_valid(value)
}

fn digest(byte: char) -> String {
    format!("sha256:{}", byte.to_string().repeat(64))
}
fn blob(byte: char) -> Value {
    json!({"digest":digest(byte),"byte_length":"12"})
}
fn artifact(kind: &str, byte: char) -> Value {
    json!({"kind":kind,"format_revision":1,"digest":digest(byte),"byte_length":"12"})
}
fn profile() -> Value {
    json!({"id":"verifier.synthetic","revision":1,"digest":digest('0')})
}
fn asset(id: &str, role: &str, byte: char) -> Value {
    json!({"id":id,"role":role,"filename":format!("{id}.bin"),"blob":blob(byte),"locations":[format!("https://example.invalid/releases/{id}")]})
}

fn manifest_value() -> Value {
    json!({
      "kind":"migra.release","format_revision":1,"id":"release_synthetic","product":"migra","version":"1.2.3",
      "source":{"repository":"https://example.invalid/migra","commit":"a".repeat(40),"tag":"v1.2.3","workflow_repository":"https://example.invalid/migra","workflow_path":".github/workflows/release.yml","workflow_commit":"b".repeat(40)},
      "published_at":"2026-11-03T00:00:00Z",
      "profiles":{"cli_api_versions":[1],"installer_api_versions":[1],"schema_bundle":artifact("migra.schemas",'1'),"reader_profiles":[profile()],"writer_profiles":[],"control_profiles":[]},
      "platforms":[{
        "target":"x86_64-unknown-linux-gnu","archive":asset("archive_linux","archive",'2'),
        "members":[
          {"path":"bin/migra","blob":blob('3'),"role":"executable","executable":true},
          {"path":"schemas/bundle.json","blob":blob('1'),"role":"schema","executable":false},
          {"path":"completions/migra.sh","blob":blob('4'),"role":"completion","executable":false},
          {"path":"LICENSE","blob":blob('5'),"role":"license","executable":false}
        ],"executable_member":"bin/migra","installer":asset("installer_linux","installer",'6'),
        "sbom":asset("sbom_linux","sbom",'7'),"provenance":artifact("migra.provenance",'8'),
        "native_conformance":artifact("migra.native_result",'9'),"prerequisites":[]
      }],"shared_assets":[],"bootstrap":[],"support_policy":artifact("migra.support",'a'),"build_evidence":[artifact("migra.build",'b')]
    })
}

#[test]
fn selected_release_binds_exact_manifest_to_platform() {
    use migra_contracts::codec::canonical_json;
    use migra_contracts::{ArtifactRef, UInt64Decimal};
    use migra_release::{ReleaseSelection, ReleaseSelectionError as Error};

    let value = manifest_value();
    let canonical = canonical_json("migra/release/1/jcs-rfc8785-v1", &value).unwrap();
    let manifest_ref = ArtifactRef {
        kind: "migra.release".into(),
        format_revision: 1,
        digest: canonical.digest,
        byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
    };
    let manifest: ReleaseManifest = serde_json::from_value(value).unwrap();
    let target = NativeTarget::X86_64UnknownLinuxGnu;

    let resolve = |target, api| {
        ReleaseSelection::resolve(&manifest, &manifest_ref, &manifest.version, target, api)
    };
    let selected = resolve(target, 1).unwrap();
    assert_eq!(selected.canonical_manifest(), canonical.bytes);
    assert_eq!(selected.executable(), &manifest.platforms[0].members[0]);
    assert_eq!(selected.asset_blobs().count(), 3);
    assert_eq!(
        resolve(target, 2).err(),
        Some(Error::UnsupportedInstallerApi)
    );
    assert_eq!(
        resolve(NativeTarget::Aarch64AppleDarwin, 1).err(),
        Some(Error::UnsupportedTarget)
    );

    let mut modified = manifest.clone();
    modified.source.commit.0 = "0".repeat(40);
    let resolve_modified = |modified: &ReleaseManifest| {
        ReleaseSelection::resolve(modified, &manifest_ref, &manifest.version, target, 1).err()
    };
    assert_eq!(resolve_modified(&modified), Some(Error::ManifestIdentity));
    modified.platforms[0].members[1].path = RelativePath("bin/MIGRA".into());
    assert_eq!(
        resolve_modified(&modified),
        Some(Error::InvalidPlatformAssets)
    );
}

// Semantic contract oracle only, deliberately confined to tests. A provider must
// eventually supply independent byte/trust/OS evidence for these predicates.
fn manifest_violations(m: &ReleaseManifest) -> BTreeSet<&'static str> {
    let mut errors = BTreeSet::new();
    let mut targets = BTreeSet::new();
    let mut assets = BTreeSet::new();
    for p in &m.platforms {
        if !targets.insert(serde_json::to_string(&p.target).unwrap()) {
            errors.insert("duplicate_target");
        }
        for a in [&p.archive, &p.installer, &p.sbom] {
            if !assets.insert(a.id.0.as_str()) {
                errors.insert("duplicate_asset_id");
            }
        }
        if p.archive.role != ReleaseAssetRole::Archive
            || p.installer.role != ReleaseAssetRole::Installer
            || p.sbom.role != ReleaseAssetRole::Sbom
        {
            errors.insert("asset_role");
        }
        let mut paths = BTreeSet::new();
        for member in &p.members {
            if !paths.insert(&member.path.0) {
                errors.insert("duplicate_member");
            }
        }
        for required in [
            ArchiveMemberRole::Executable,
            ArchiveMemberRole::Schema,
            ArchiveMemberRole::Completion,
            ArchiveMemberRole::License,
        ] {
            if !p.members.iter().any(|member| member.role == required) {
                errors.insert("member_closure");
            }
        }
        if !p.members.iter().any(|member| {
            member.path == p.executable_member
                && member.role == ArchiveMemberRole::Executable
                && member.executable
        }) {
            errors.insert("executable_member");
        }
        let windows = matches!(
            p.target,
            NativeTarget::X86_64PcWindowsMsvc | NativeTarget::Aarch64PcWindowsMsvc
        );
        if windows != p.selector_member.is_some() {
            errors.insert("selector_target");
        }
        if let Some(selector) = &p.selector_member
            && !p.members.iter().any(|member| {
                &member.path == selector
                    && member.role == ArchiveMemberRole::Selector
                    && member.executable
            })
        {
            errors.insert("selector_member");
        }
    }
    for a in &m.shared_assets {
        if !assets.insert(a.id.0.as_str()) {
            errors.insert("duplicate_asset_id");
        }
    }
    errors
}

#[test]
fn synthetic_manifest_is_structural_data_and_not_trust_evidence() {
    let value = manifest_value();
    assert!(conforms::<ReleaseManifest>(&value));
    let manifest: ReleaseManifest = serde_json::from_value(value).unwrap();
    assert!(manifest_violations(&manifest).is_empty());
    assert_eq!(manifest.platforms.len(), 1);
    assert!(matches!(
        manifest.platforms[0].target,
        NativeTarget::X86_64UnknownLinuxGnu
    ));
}

#[test]
fn rejects_manifest_shape_identity_and_untrusted_uri_overrides() {
    let base = manifest_value();
    let invalid = [
        ("/product", json!("another_product")),
        ("/format_revision", json!(2)),
        ("/version", json!("latest")),
        ("/version", json!("^1.2.3")),
        ("/version", json!("01.2.3")),
        ("/version", json!("1.2.3-01")),
        ("/platforms/0/target", json!("riscv64-unknown-linux-gnu")),
        ("/source/repository", json!("http://example.invalid/migra")),
        (
            "/source/repository",
            json!("https://token@example.invalid/migra"),
        ),
        (
            "/source/repository",
            json!("https://example.invalid/migra#fragment"),
        ),
        ("/source/commit", json!("main")),
        ("/platforms/0/archive/blob/byte_length", json!(12)),
        (
            "/platforms/0/archive/blob/digest",
            json!(format!("sha256:{}", "A".repeat(64))),
        ),
        ("/platforms", json!([])),
        ("/profiles/reader_profiles", json!([])),
    ];
    for (pointer, bad) in invalid {
        let mut value = base.clone();
        *value.pointer_mut(pointer).unwrap() = bad;
        assert!(
            !conforms::<ReleaseManifest>(&value),
            "accepted {pointer}: {value}"
        );
    }
    for name in [
        "digest",
        "signatures",
        "trust_root",
        "verified",
        "download_hook",
    ] {
        let mut value = base.clone();
        value[name] = json!("self_approved");
        assert!(!conforms::<ReleaseManifest>(&value), "unknown {name}");
        assert!(serde_json::from_value::<ReleaseManifest>(value).is_err());
    }
}

#[test]
fn exact_semver_preserves_prerelease_and_build_identity() {
    for version in ["0.0.0", "1.2.3-rc.1", "1.2.3+build.9", "1.2.3-rc.1+build.9"] {
        assert!(conforms::<ExactVersion>(&json!(version)), "{version}");
    }
    for version in [
        "", "v1.2.3", "stable", "1.2", "1.2.3 ", ">=1.2.3", "1.2.3-", "1.2.3+",
    ] {
        assert!(!conforms::<ExactVersion>(&json!(version)), "{version}");
    }
}

#[test]
fn path_shape_rejects_escape_and_safe_filename_is_not_a_path() {
    for path in [
        "../migra",
        "/bin/migra",
        "C:/migra",
        "\\\\server\\share",
        "a/../migra",
        "a/./migra",
        "a\\migra",
        "a//migra",
        "a/",
        "",
        "a\0b",
    ] {
        assert!(!conforms::<RelativePath>(&json!(path)), "{path:?}");
    }
    for filename in ["../archive", "a/b", "a\\b", "C:archive", ".", "..", ""] {
        assert!(!conforms::<SafeFilename>(&json!(filename)), "{filename:?}");
    }
    assert!(conforms::<RelativePath>(&json!("bin/migra")));
    assert!(conforms::<SafeFilename>(&json!("migra-1.2.3.tar.gz")));
}

#[test]
fn manifest_semantics_reject_duplicate_roles_missing_closure_and_selector_mismatch() {
    let base: ReleaseManifest = serde_json::from_value(manifest_value()).unwrap();
    let mut m = base.clone();
    m.platforms.push(m.platforms[0].clone());
    assert!(manifest_violations(&m).contains("duplicate_target"));
    assert!(manifest_violations(&m).contains("duplicate_asset_id"));
    let mut m = base.clone();
    let duplicate = m.platforms[0].members[0].clone();
    m.platforms[0].members.push(duplicate);
    assert!(manifest_violations(&m).contains("duplicate_member"));
    let mut m = base.clone();
    m.platforms[0]
        .members
        .retain(|x| x.role != ArchiveMemberRole::License);
    assert!(manifest_violations(&m).contains("member_closure"));
    let mut m = base.clone();
    m.platforms[0].members[0].executable = false;
    assert!(manifest_violations(&m).contains("executable_member"));
    let mut m = base.clone();
    m.platforms[0].target = NativeTarget::X86_64PcWindowsMsvc;
    assert!(manifest_violations(&m).contains("selector_target"));
    let mut m = base;
    m.platforms[0].archive.role = ReleaseAssetRole::Installer;
    assert!(manifest_violations(&m).contains("asset_role"));
}

#[test]
fn pin_has_exact_shared_identity_no_local_authority_or_installation_path() {
    let pin = json!({"version":"1.2.3","release_manifest_ref":{"id":"release_synthetic","digest":digest('a')},"platforms":[{"target":"x86_64-unknown-linux-gnu","archive_digest":digest('b'),"executable_digest":digest('c')}]});
    assert!(conforms::<CliPin>(&pin));
    for name in [
        "installation_id",
        "executable_path",
        "trust_roots",
        "auto_reexec",
    ] {
        let mut bad = pin.clone();
        bad[name] = json!("local");
        assert!(!conforms::<CliPin>(&bad));
    }
    let mut bad = pin;
    bad["version"] = json!("stable");
    assert!(!conforms::<CliPin>(&bad));
}

#[test]
fn trust_snapshot_cannot_be_smuggled_into_offline_bundle() {
    let bundle = json!({"kind":"migra.install_bundle","format_revision":2,"release_manifest":manifest_value(),"manifest_ref":artifact("migra.release",'c'),"targets":["x86_64-unknown-linux-gnu"],"assets":[{"blob":blob('2'),"path":"blobs/archive","role":"archive"}],"minimum_installer":"1.2.0"});
    assert!(conforms::<InstallBundle>(&bundle));
    for field in [
        "trust",
        "allowed_signers",
        "roots",
        "network_fallback",
        "grant",
    ] {
        let mut bad = bundle.clone();
        bad[field] = json!({});
        assert!(!conforms::<InstallBundle>(&bad));
    }
    let mut bad = bundle;
    bad["targets"] = json!(["x86_64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"]);
    assert!(!conforms::<InstallBundle>(&bad));
}

#[test]
fn native_target_wire_set_is_exactly_the_six_decided_platforms() {
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "aarch64-pc-windows-msvc",
    ] {
        assert!(conforms::<NativeTarget>(&json!(target)));
        let _: NativeTarget = serde_json::from_value(json!(target)).unwrap();
    }
    for target in [
        "x86_64-unknown-linux-musl",
        "wasm32-wasi",
        "x86_64-pc-windows-gnu",
        "linux-amd64",
    ] {
        assert!(!conforms::<NativeTarget>(&json!(target)));
    }
}

#[test]
fn verification_claims_list_only_performed_integrity_checks() {
    let checks: Vec<_> = [
        "manifest_digest",
        "product_version",
        "target",
        "archive_digest",
        "installer_compatibility",
    ]
    .iter()
    .map(|code| json!({"code":code,"status":"satisfied","evidence_refs":[]}))
    .collect();
    let summary = json!({"manifest_ref":artifact("migra.release",'a'),"version":"1.2.3","target":"x86_64-unknown-linux-gnu","archive":blob('2'),"executable":blob('3'),"installer_digest":digest('6'),"checks":checks,"verified_at":"2026-11-03T00:00:00Z"});
    // A structurally valid summary still cannot construct a VerifiedReleaseToken.
    assert!(conforms::<VerifiedReleaseSummary>(&summary));
    for status in ["unknown", "unsatisfied", "not_checked"] {
        let mut bad = summary.clone();
        bad["checks"][0]["status"] = json!(status);
        assert!(!conforms::<VerifiedReleaseSummary>(&bad));
    }
    let mut bad = summary;
    bad["checks"][0]["code"] = json!("signer_issuer");
    assert!(!conforms::<VerifiedReleaseSummary>(&bad));
}

#[test]
fn bootstrap_never_wraps_native_json_or_claims_pre_native_envelope() {
    let base = json!({"version":"1.2.3","release_manifest_ref":{"id":"release_synthetic","digest":digest('a')},"script":blob('b'),"installers":[{"target":"x86_64-unknown-linux-gnu","installer_digest":digest('6'),"bundle":blob('c')}],"activation":{"type":"if_absent"},"output_passthrough":{"progress_stream":"stderr","native_stdout":"exact_passthrough","preserve_native_exit":true,"pre_native_envelope":"forbidden"}});
    assert!(conforms::<BootstrapBinding>(&base));
    for (pointer, value) in [
        ("/version", json!("latest")),
        ("/output_passthrough/progress_stream", json!("stdout")),
        (
            "/output_passthrough/native_stdout",
            json!("banner_and_json"),
        ),
        (
            "/output_passthrough/pre_native_envelope",
            json!("synthesized"),
        ),
    ] {
        let mut bad = base.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(!conforms::<BootstrapBinding>(&bad), "{pointer}");
    }
}
