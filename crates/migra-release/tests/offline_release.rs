use migra_contracts::codec::{canonical_json, sha256};
use migra_contracts::release::*;
use migra_contracts::{ArtifactRef, BlobRef, OpaqueId, Revision, UInt64Decimal};
use migra_core::{Budget, ScalarSemantics, StandardScalars};
use migra_platform::*;
use migra_release::*;
use serde_json::{Value, json};

const TARGET: NativeTarget = NativeTarget::X86_64UnknownLinuxGnu;

#[test]
fn offline_admission_authenticates_exact_manifest_provenance_and_assets() {
    use OfflineReleaseError as Error;
    let fixture: Value =
        serde_json::from_str(include_str!("../fixtures/offline-release.json")).unwrap();
    let manifest: ReleaseManifest = serde_json::from_value(fixture["manifest"].clone()).unwrap();
    let root = serde_json::to_vec(&fixture["trusted_root"]).unwrap();
    let profile = ProfileRef {
        id: OpaqueId("fixture-profile".into()),
        revision: 1,
        digest: sha256(b"fixture profile"),
    };
    let as_of = Timestamp("2025-06-03T00:00:00Z".into());
    let revoked = canonical_json(
        "migra/revocation/1/jcs-rfc8785-v1",
        &json!({
            "kind": "migra.revocation", "format_revision": 1, "as_of": as_of, "revoked": []
        }),
    )
    .unwrap();
    let trust = TrustSnapshot {
        policy_id: OpaqueId("fixture-policy".into()),
        revision: Revision("fixture-revision".into()),
        digest: sha256(b"fixture policy"),
        allowed_signers: vec![SignerConstraint {
            issuer: HttpsUrl(fixture["issuer"].as_str().unwrap().into()),
            subject: fixture["signer"].as_str().unwrap().into(),
        }],
        allowed_sources: vec![SourceConstraint {
            repository: manifest.source.repository.clone(),
            workflow_path: manifest.source.workflow_path.clone(),
            workflow_ref: WorkflowRef::Exact {
                r#ref: "refs/tags/v1.2.3".into(),
                commit: manifest.source.workflow_commit.clone(),
            },
        }],
        roots: vec![blob(&root)],
        revocation: RevocationRequirement::OfflineSnapshot {
            evidence: ArtifactRef {
                kind: "migra.revocation".into(),
                format_revision: 1,
                digest: revoked.digest,
                byte_length: UInt64Decimal(revoked.bytes.len().to_string()),
            },
            as_of: as_of.clone(),
        },
        accepted_verifier: profile.clone(),
    };
    let build = SlsaBuildExpectation {
        builder: fixture["build"]["builder"].as_str().unwrap().into(),
        build_type: fixture["build"]["build_type"].as_str().unwrap().into(),
        external_parameters: fixture["build"]["external_parameters"].clone(),
    };
    let native = NativeReleaseTrust {
        target: TARGET,
        installer_api: 1,
        support_policy: manifest.support_policy.clone(),
        approved_results: vec![manifest.platforms[0].native_conformance.clone()],
    };
    let signing = OfflineSigningTrust::load(&profile, trust.clone(), &[&root]).unwrap();
    assert_eq!(
        OfflineReleaseVerifier::load(&signing, &build, &native, b"").err(),
        Some(Error::RevocationUnavailable)
    );
    assert_eq!(
        OfflineReleaseVerifier::load(&signing, &build, &native, b"{}").err(),
        Some(Error::RevocationIntegrity)
    );
    let verifier = OfflineReleaseVerifier::load(&signing, &build, &native, &revoked.bytes).unwrap();

    let request = || {
        let canonical =
            canonical_json("migra/release/1/jcs-rfc8785-v1", &fixture["manifest"]).unwrap();
        let reference = ArtifactRef {
            kind: "migra.release".into(),
            format_revision: 1,
            digest: canonical.digest,
            byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
        };
        let signature = serde_json::to_vec(&fixture["signature"]).unwrap();
        let statement = fixture["statement"].as_str().unwrap().as_bytes().to_vec();
        let provenance = serde_json::to_vec(&fixture["provenance_bundle"]).unwrap();
        let evidence = ReleaseEvidence {
            manifest_ref: reference.clone(),
            signatures: vec![ReleaseSignature {
                subject: reference.digest.clone(),
                sigstore_bundle: blob(&signature),
            }],
            provenance: vec![ReleaseProvenance {
                subject: reference.digest.clone(),
                statement: blob(&statement),
                signature_bundle: blob(&provenance),
            }],
            native_results: vec![NativeConformanceRef {
                target: TARGET,
                evidence: manifest.platforms[0].native_conformance.clone(),
            }],
        };
        let assets = fixture["assets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().as_bytes().to_vec())
            .chain([signature, statement, provenance]);
        VerifyReleaseRequest::<FixturePlatform> {
            context: ReleaseContext {
                correlation_id: StandardScalars
                    .identity("offline-release-test".into())
                    .unwrap(),
                deadline: None,
                budget: Budget {
                    limits: [
                        (
                            StandardScalars.name("release.asset_bytes".into()).unwrap(),
                            128_000,
                        ),
                        (
                            StandardScalars.name("release.asset_count".into()).unwrap(),
                            20,
                        ),
                    ]
                    .into_iter()
                    .collect(),
                },
            },
            manifest: manifest.clone(),
            manifest_ref: reference,
            evidence,
            available_assets: assets
                .map(|bytes| {
                    let blob = blob(&bytes);
                    AssetSnapshot {
                        blob: blob.clone(),
                        snapshot: FileSnapshot {
                            blob,
                            read: FixtureRead(bytes),
                            source_display_path: None,
                        },
                    }
                })
                .collect(),
            trust: trust.clone(),
            requested_version: manifest.version.clone(),
            target: TARGET,
            installer_identity: InstallerIdentity {
                version: manifest.version.clone(),
                executable_digest: manifest.platforms[0].installer.blob.digest.clone(),
            },
        }
    };

    let result = verifier.verify_release(request()).unwrap();
    assert_eq!(result.manifest(), &manifest);
    assert_eq!(result.summary().checks.len(), 10);
    assert!(
        result
            .summary()
            .checks
            .iter()
            .all(|check| check.status == VerificationStatus::Satisfied)
    );
    assert_eq!(
        result.summary().freshness,
        VerificationFreshness::OfflineAsOf { timestamp: as_of }
    );

    let identity = result.runtime_identity(1).unwrap();
    assert_eq!(
        identity.requirement().release_manifest,
        result.summary().manifest_ref
    );
    assert_eq!(
        identity.requirement().executable_digest,
        result.summary().executable.digest
    );
    assert_eq!(
        identity.requirement().native_target,
        "x86_64-unknown-linux-gnu"
    );
    assert_eq!(
        result.runtime_identity(2).err(),
        Some(RuntimePinError::IncompatibleCliApi)
    );
    let mut current: migra_contracts::commands::LockDocument = serde_json::from_str(include_str!(
        "../../migra-contracts/fixtures/lock-document-v1.json"
    ))
    .unwrap();
    current.cli = None;
    let revision = Revision("original-lock-revision".into());
    assert_eq!(
        identity.verify_lock(&current),
        Err(RuntimePinError::MissingPin)
    );
    assert_eq!(
        identity
            .prepare_pin(&current, &revision, &Revision("older".into()))
            .err(),
        Some(RuntimePinError::RevisionConflict)
    );
    let edit = identity
        .prepare_pin(&current, &revision, &revision)
        .unwrap();
    assert_eq!(edit.expected(), &revision);
    assert_eq!(edit.requirement(), identity.requirement());
    assert_eq!(identity.verify_lock(edit.replacement()), Ok(()));
    let mut comparable = edit.replacement().clone();
    comparable.cli = None;
    assert_eq!(comparable, current);
    let mut substituted_pin = edit.replacement().clone();
    substituted_pin.cli.as_mut().unwrap().platforms[0].archive_digest = sha256(b"changed archive");
    assert_eq!(
        identity.verify_lock(&substituted_pin),
        Err(RuntimePinError::PinMismatch)
    );

    let mut substituted = request();
    substituted.available_assets[0].snapshot.read.0[0] ^= 1;
    assert_eq!(
        verifier.verify_release(substituted).err(),
        Some(Error::Authenticity(ReleaseAuthenticityError::Asset(
            ReleaseAssetError::Integrity
        )))
    );
    let mut foreign_target = request();
    foreign_target.target = NativeTarget::Aarch64AppleDarwin;
    assert_eq!(
        verifier.verify_release(foreign_target).err(),
        Some(Error::IncompatiblePlatform)
    );
    let mut foreign_policy = request();
    foreign_policy.trust.roots.clear();
    assert_eq!(
        verifier.verify_release(foreign_policy).err(),
        Some(Error::TrustChanged)
    );

    let mut wrong_installer = request();
    wrong_installer.installer_identity.executable_digest = sha256(b"different installer");
    assert_eq!(
        verifier.verify_release(wrong_installer).err(),
        Some(Error::IncompatibleInstaller)
    );
    let mut unavailable_asset = request();
    let missing = unavailable_asset.available_assets.remove(0).blob;
    assert_eq!(
        verifier.verify_release(unavailable_asset).err(),
        Some(Error::Authenticity(ReleaseAuthenticityError::Asset(
            ReleaseAssetError::Unavailable(missing)
        )))
    );
    #[cfg(unix)]
    verify_directory(&verifier, &profile, request);
}

#[cfg(unix)]
fn verify_directory(
    verifier: &OfflineReleaseVerifier<'_>,
    profile: &ProfileRef,
    request: impl Fn() -> VerifyReleaseRequest<FixturePlatform>,
) {
    use std::{fs, os::unix::ffi::OsStrExt, time::SystemTime};
    const FILE: &str = "bundle.json";
    struct FixtureDirectory(std::path::PathBuf);
    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "migra-release-{}-{}", std::process::id(),
        SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_nanos(),
    )));
    fs::create_dir(&directory.0).unwrap();
    let input = request();
    let mut assets = Vec::new();
    for (index, asset) in input.available_assets.into_iter().enumerate() {
        let filename = format!("asset-{index}");
        fs::write(directory.0.join(&filename), asset.snapshot.read.0).unwrap();
        assets.push(BundleAsset {
            blob: asset.blob,
            path: migra_contracts::release::RelativePath(filename),
            role: ReleaseAssetRole::OtherEvidence,
        });
    }
    let mut descriptor = InstallBundle {
        kind: InstallBundleKind::InstallBundle,
        format_revision: 1,
        release_manifest: input.manifest,
        release_evidence: input.evidence,
        targets: vec![TARGET],
        assets,
        minimum_installer: input.requested_version.clone(),
        verifier_profile: profile.clone(),
    };
    let path = directory.0.join(FILE);
    fs::write(&path, serde_json::to_vec(&descriptor).unwrap()).unwrap();
    let root = unix::Directory::open(RootOpen {
        path: NativePath::Unix {
            bytes: directory.0.as_os_str().as_bytes().to_vec(),
        },
        mode: RootMode::ExistingReadOnly,
        ctx: PlatformContext {
            operation_id: NativeOperationId(b"release-fixture".to_vec()),
            deadline_monotonic_ns: None,
            max_read_bytes: 262144,
            max_write_bytes: 0,
            max_entries: 128,
            max_processes: 0,
        },
    })
    .unwrap_or_else(|error| panic!("fixture root: {:?}", error.code));
    let verify = || {
        let input = request();
        let locator = migra_platform::RelativePath {
            segments: vec![NativePath::Unix {
                bytes: FILE.as_bytes().to_vec(),
            }],
        };
        verifier.verify_bundle_directory(
            &root,
            locator,
            input.context,
            input.requested_version,
            input.target,
            input.installer_identity,
        )
    };
    assert_eq!(verify().unwrap().summary().manifest_ref, input.manifest_ref);

    descriptor.minimum_installer = ExactVersion("2.0.0".into());
    fs::write(&path, serde_json::to_vec(&descriptor).unwrap()).unwrap();
    assert_eq!(
        verify().err(),
        Some(OfflineBundleError::IncompatibleInstaller)
    );
    descriptor.minimum_installer = ExactVersion("1.2.3".into());
    descriptor.assets[0].path.0 = "../asset-0".into();
    fs::write(&path, serde_json::to_vec(&descriptor).unwrap()).unwrap();
    assert_eq!(
        verify().err(),
        Some(OfflineBundleError::InvalidAssetInventory)
    );
}

fn blob(bytes: &[u8]) -> BlobRef {
    BlobRef {
        digest: sha256(bytes),
        byte_length: UInt64Decimal(bytes.len().to_string()),
    }
}

struct FixturePlatform;
struct FixtureRead(Vec<u8>);
struct Identity;
enum Disabled {}

impl FileIdentity for Identity {}
impl ChangeToken for Identity {}
impl RootHandle for Disabled {}
impl RootMutationGuard for Disabled {}
impl ExecutableHandle for Disabled {}
impl OwnedNativeHandle for Disabled {}

impl PlatformTypes for FixturePlatform {
    type Identity = Identity;
    type Change = Identity;
    type Root = Disabled;
    type Read = FixtureRead;
    type Stage = Disabled;
    type Guard = Disabled;
    type Executable = Disabled;
    type Child = Disabled;
    type NativeHandle = Disabled;
    type Io = Disabled;
    type Listener = Disabled;
    type Channel = Disabled;
}

impl ReadHandle for FixtureRead {
    type Types = FixturePlatform;
    fn observe(&self) -> Result<FileObservation<Self::Types>, PlatformError> {
        Ok(FileObservation {
            identity: Identity,
            change: Identity,
            byte_length: self.0.len() as u64,
            regular_file: true,
        })
    }
    fn capture_evidence(
        &self,
        _: Vec<u8>,
        _: &Self,
        _: migra_platform::RelativePath,
        _: Sha256Bytes,
    ) -> Result<NativeFileEvidence, PlatformError> {
        unreachable!("release verification never changes file ownership")
    }
    fn read(&mut self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        let offset = range.offset as usize;
        let end = (offset + range.max_bytes.min(97) as usize).min(self.0.len());
        Ok(NativeChunk {
            offset: range.offset,
            bytes: self.0[offset..end].to_vec(),
            end: end == self.0.len(),
        })
    }
    fn close(self) -> Result<(), PlatformError> {
        Ok(())
    }
}

impl StagingHandle for Disabled {
    type Types = FixturePlatform;
    fn create_entry(&mut self, _: StageEntry) -> Result<(), PlatformError> {
        match *self {}
    }
    fn write(
        &mut self,
        _: Option<migra_platform::RelativePath>,
        _: u64,
        _: &[u8],
    ) -> Result<u64, PlatformError> {
        match *self {}
    }
    fn sync(&mut self) -> Result<NativeDurability, PlatformError> {
        match *self {}
    }
    fn observe(
        &self,
        _: Option<migra_platform::RelativePath>,
    ) -> Result<FileObservation<Self::Types>, PlatformError> {
        match *self {}
    }
}

impl ChildHandle for Disabled {
    type Types = FixturePlatform;
    fn observe(&self) -> Result<WaitResult, PlatformError> {
        match *self {}
    }
    fn wait(&mut self, _: PlatformContext) -> Result<WaitResult, PlatformError> {
        match *self {}
    }
    fn request_stop(&mut self, _: StopRequest) -> StopResult {
        match *self {}
    }
    fn take_pipe(&mut self, _: PipeName) -> Result<Disabled, PlatformError> {
        match *self {}
    }
    fn close(self) -> Result<(), PlatformError> {
        match self {}
    }
}

impl IoHandle for Disabled {
    fn read(&mut self, _: u64, _: PlatformContext) -> Result<NativeChunk, PlatformError> {
        match *self {}
    }
    fn write(&mut self, _: &[u8], _: PlatformContext) -> Result<u64, PlatformError> {
        match *self {}
    }
    fn close(self) -> Result<(), PlatformError> {
        match self {}
    }
}

impl IpcListenerHandle for Disabled {
    type Types = FixturePlatform;
    fn accept(&mut self, _: PlatformContext) -> Result<Disabled, PlatformError> {
        match *self {}
    }
    fn close(self) -> Result<(), PlatformError> {
        match self {}
    }
}

impl IpcChannelHandle for Disabled {
    fn peer(&self) -> PeerObservation {
        match *self {}
    }
    fn read(&mut self, _: u64, _: PlatformContext) -> Result<NativeChunk, PlatformError> {
        match *self {}
    }
    fn write(&mut self, _: &[u8], _: PlatformContext) -> Result<u64, PlatformError> {
        match *self {}
    }
    fn close(self) -> Result<(), PlatformError> {
        match self {}
    }
}
