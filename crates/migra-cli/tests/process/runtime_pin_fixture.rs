//! Exact signed cache and native catalog fixture for the worktree pin command.
use super::*;
use migra_app::foundation::{CallContext, PortError};
use migra_contracts::{
    self as w,
    codec::{canonical_json, sha256},
    storage::*,
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_platform::NativePath;
use migra_store::catalog::CatalogChanges;
use serde_json::{Value, json};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{DirBuilderExt, OpenOptionsExt},
};

const VERSION: &str = "1.2.3";
const TARGET: &str = "x86_64-unknown-linux-gnu";

#[test]
fn runtime_pin_uses_retained_signed_release_and_replays_without_the_current_file() {
    let temp = Project::new();
    let source = temp.0.join("checkout");
    let home = temp.0.join("home");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&home).unwrap();
    let init = run_with_home(&source, &["init", "--output", "json"], Some(&home));
    assert_eq!(
        init.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&init.stdout)
    );
    let observed = run_with_home(
        &source,
        &["lock", "check", "--cli", "--output", "json"],
        Some(&home),
    );
    assert_eq!(
        observed.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&observed.stdout)
    );
    let lock: Value = serde_json::from_slice(&observed.stdout).unwrap();
    let revision = lock["data"]["lock_revision"].as_str().unwrap();
    let state = home.join(".migra");
    let requirement = cached_release(&state);
    adopt_fixture_resources(&source, &state, &requirement);

    let args = [
        "lock",
        "update",
        "--cli",
        VERSION,
        "--if-revision",
        revision,
        "--request-id",
        "runtime-original",
        "--output",
        "json",
    ];
    let first = run_with_home(&source, &args, Some(&home));
    let output: Value = serde_json::from_slice(&first.stdout).unwrap_or_else(|_| {
        panic!(
            "stdout={} stderr={}",
            String::from_utf8_lossy(&first.stdout),
            String::from_utf8_lossy(&first.stderr)
        )
    });
    assert_eq!(first.status.code(), Some(0), "{output}");
    assert_eq!(
        output["data"]["mutation"]["resource"]["cli"]["version"],
        VERSION
    );
    assert_eq!(output["data"]["mutation"]["replayed"], false);
    let path = source.join("migra.lock.json");
    let pinned: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(pinned["cli"]["version"], VERSION);
    let gate = run_with_home(
        &source,
        &["lock", "check", "--cli", "--output", "json"],
        Some(&home),
    );
    let gate_output: Value = serde_json::from_slice(&gate.stdout).unwrap();
    assert_eq!(gate.status.code(), Some(5), "{gate_output}");
    assert_eq!(
        gate_output["data"]["gate"]["checks"][0]["status"],
        "satisfied"
    );
    assert_eq!(
        gate_output["data"]["gate"]["checks"][1]["status"],
        "unsatisfied"
    );

    fs::write(&path, b"worktree edited after pin commit").unwrap();
    fs::remove_file(
        state
            .join("release-trust")
            .join(VERSION)
            .join("policy.json"),
    )
    .unwrap();
    let replay = run_with_home(&source, &args, Some(&home));
    let restored: Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(replay.status.code(), Some(0), "{restored}");
    assert_eq!(restored["data"]["mutation"]["replayed"], true);
    assert_eq!(
        restored["data"]["mutation"]["receipt_ref"],
        output["data"]["mutation"]["receipt_ref"]
    );
    assert_eq!(
        restored["data"]["mutation"]["revision"],
        output["data"]["mutation"]["revision"]
    );
    assert_eq!(
        fs::read(&path).unwrap(),
        b"worktree edited after pin commit"
    );

    let query = run_with_home(
        &source,
        &["request", "show", "runtime-original", "--output", "json"],
        Some(&home),
    );
    let recorded: Value = serde_json::from_slice(&query.stdout).unwrap();
    assert_eq!(query.status.code(), Some(0), "{recorded}");
    assert_eq!(recorded["data"]["disposition"], "committed");
    assert_eq!(
        recorded["data"]["receipt_ref"],
        output["data"]["mutation"]["receipt_ref"]
    );

    let different = run_with_home(
        &source,
        &[
            "lock",
            "update",
            "--cli",
            "1.2.4",
            "--if-revision",
            revision,
            "--request-id",
            "runtime-original",
            "--output",
            "json",
        ],
        Some(&home),
    );
    assert_eq!(
        different.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&different.stdout)
    );
}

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

fn cached_release(state: &Path) -> RuntimeRequirement {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../migra-release/fixtures/offline-release.json"
    ))
    .unwrap();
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
        "target":TARGET, "support_policy":fixture["manifest"]["support_policy"], "native_results":[platform["native_conformance"]],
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

fn adopt_fixture_resources(source: &Path, state: &Path, requirement: &RuntimeRequirement) {
    let native = |path: &Path| NativePath::Unix {
        bytes: path.as_os_str().as_bytes().to_vec(),
    };
    let call = CallContext {
        correlation_id: StandardScalars
            .identity("runtime-catalog-fixture".into())
            .unwrap(),
        deadline: Some(Instant::now() + Duration::from_secs(10)),
        budget: c::Budget {
            limits: [
                ("catalog.bytes", 16 * 1024 * 1024),
                ("catalog.records", 512),
                ("catalog.operations", 512),
                ("source.path_segments", 64),
                ("host.identity_bytes", 32),
            ]
            .into_iter()
            .map(|(name, value)| (StandardScalars.name(name.into()).unwrap(), value))
            .collect(),
        },
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let owner = runtime
        .block_on(
            migra_cli::local_initialization::LocalInitializationHost::open(
                native(source),
                native(state),
                call.clone(),
                None,
                |_, _: &CallContext| -> PortError { panic!("fixture native authorization") },
                |_, _: &CallContext| -> PortError { panic!("fixture authorization") },
            ),
        )
        .unwrap_or_else(|_| panic!("runtime catalog fixture owner"));
    let catalog = owner.runtime().session();
    let release = ResourceSubject::Artifact {
        artifact: requirement.release_manifest.clone(),
    };
    let runtime_resource = ResourceSubject::RuntimeBytes {
        requirement: requirement.clone(),
    };
    for (index, (subject, closure_members)) in
        [(release.clone(), vec![]), (runtime_resource, vec![release])]
            .into_iter()
            .enumerate()
    {
        let op = w::OpaqueId(format!("test-runtime-publish-{index}"));
        let begun = catalog.execute(
            StandardScalars.identity(op.0.clone()).unwrap(),
            CatalogChanges {
                resources: vec![ResourceCommand::BeginPublication {
                    subject: subject.clone(),
                    original_operation_id: op.clone(),
                    expected: ExpectedRevision::Absent {},
                    closure_members,
                    publication_pin: Box::new(PinAcquireRequestBody {
                        operation_id: op.clone(),
                        pin_id: w::OpaqueId(format!("test-runtime-pin-{index}")),
                        subject: subject.clone(),
                        owner: PinOwner::Publication {
                            operation_id: op.clone(),
                        },
                        expected: ExpectedRevision::Absent {},
                        evidence_refs: vec![requirement.release_manifest.clone()],
                    }),
                }],
                ..Default::default()
            },
            &call,
        );
        let CatalogCommitOutcome::Committed { value, .. } = begun else {
            panic!("fixture runtime reservation failed");
        };
        let resource_revision = value
            .changed
            .iter()
            .find_map(|row| {
                matches!(row.body, CatalogBody::Resource { .. }).then(|| row.revision.clone())
            })
            .unwrap();
        let confirmed = catalog.execute(
            StandardScalars
                .identity(format!("test-runtime-confirm-{index}"))
                .unwrap(),
            CatalogChanges {
                resources: vec![ResourceCommand::ConfirmPublication {
                    subject,
                    original_operation_id: op,
                    expected: resource_revision,
                    materialization_evidence: vec![requirement.release_manifest.clone()],
                }],
                ..Default::default()
            },
            &call,
        );
        assert!(matches!(confirmed, CatalogCommitOutcome::Committed { .. }));
    }
}
