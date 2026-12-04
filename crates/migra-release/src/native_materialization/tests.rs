use super::*;
use crate::{
    AssetSnapshot, FileSnapshot,
    archive::tests::{archive, blob, member},
};
use migra_contracts::{ArtifactRef, release::*};
use migra_platform::{NativeOperationId, NativePath, RootOpen, read_only::Directory};
#[cfg(unix)]
use std::os::unix::{
    ffi::OsStrExt,
    fs::{DirBuilderExt, PermissionsExt},
};
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
use std::{fs, path::PathBuf};

#[test]
fn publishes_durable_members_reuses_exact_install_and_refuses_corruption() {
    let temporary = Scratch(std::env::temp_dir().join(format!(
        "migra-materialization-{}-{}",
        std::process::id(),
        jiff::Timestamp::now().as_nanosecond()
    )));
    #[cfg(unix)]
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&temporary.0)
        .unwrap();
    let ctx = || PlatformContext {
        operation_id: NativeOperationId(b"native-release-materialization".to_vec()),
        deadline_monotonic_ns: None,
        max_entries: 64,
        max_read_bytes: 1_000_000,
        max_write_bytes: 1_000_000,
        max_processes: 0,
    };
    let root = ManagedDirectory::admit(
        Directory::open(RootOpen {
            path: {
                #[cfg(unix)]
                {
                    NativePath::Unix {
                        bytes: temporary.0.as_os_str().as_bytes().to_vec(),
                    }
                }
                #[cfg(windows)]
                {
                    NativePath::Windows {
                        utf16: temporary.0.as_os_str().encode_wide().collect(),
                    }
                }
            },
            mode: if cfg!(windows) {
                RootMode::CreatePrivateIfAbsent
            } else {
                RootMode::ExistingReadWrite
            },
            ctx: ctx(),
        })
        .map_err(|error| error.code)
        .unwrap(),
        &ctx(),
    )
    .map_err(|error| error.code)
    .unwrap();
    let payload = b"verified executable bytes";
    let bytes = archive(&[("bin/migra", payload, b'0')]);
    let archive = blob(&bytes);
    let executable = blob(payload);
    fs::write(temporary.0.join("archive.tar"), &bytes).unwrap();
    #[cfg(unix)]
    fs::set_permissions(
        temporary.0.join("archive.tar"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../fixtures/offline-release.json")).unwrap();
    let mut manifest: ReleaseManifest =
        serde_json::from_value(fixture["manifest"].clone()).unwrap();
    let platform = &mut manifest.platforms[0];
    platform.archive.blob = archive.clone();
    platform.members = vec![member("bin/migra", payload)];
    platform.executable_member = migra_contracts::release::RelativePath("bin/migra".into());
    let target = platform.target;
    let installer_digest = platform.installer.blob.digest.clone();
    let canonical = canonical_json(
        "migra/release/1/jcs-rfc8785-v1",
        &serde_json::to_value(&manifest).unwrap(),
    )
    .unwrap();
    let verified_at = Timestamp("2025-06-03T00:00:00Z".into());
    let summary = VerifiedReleaseSummary {
        manifest_ref: ArtifactRef {
            kind: "migra.release".into(),
            format_revision: 1,
            digest: canonical.digest,
            byte_length: UInt64Decimal(canonical.bytes.len().to_string()),
        },
        version: manifest.version.clone(),
        target,
        archive: archive.clone(),
        executable,
        installer_digest,
        checks: vec![],
        verified_at,
    };
    let install = || {
        let source = root
            .read_file(ReadOpen {
                relative: relative("archive.tar"),
                expected_identity: None,
                max_bytes: bytes.len() as u64,
                ctx: ctx(),
            })
            .map_err(|error| error.code)
            .unwrap();
        let token = VerifiedReleaseToken {
            summary: summary.clone(),
            manifest: manifest.clone(),
            _assets: vec![AssetSnapshot {
                blob: archive.clone(),
                snapshot: FileSnapshot {
                    blob: archive.clone(),
                    read: source,
                    source_display_path: None,
                },
            }],
            bundle: None,
        };
        materialize_native_release(NativeInstallRequest {
            root: &root,
            verified: &token,
            archive: ctx(),
            stage: ctx(),
        })
    };
    let original = install().unwrap();
    assert!(!original.reused);
    let installed = temporary.0.join(&original.directory_name);
    let binary = installed.join("bin/migra");
    assert_eq!(fs::read(&binary).unwrap(), payload);
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&binary).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::read(installed.join("release.json")).unwrap(),
        canonical.bytes
    );
    let reopened = install().unwrap();
    assert!(reopened.reused);
    assert_eq!(reopened.directory_name, original.directory_name);
    fs::write(&binary, b"changed executable bytes!").unwrap();
    assert!(install().is_err());
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
