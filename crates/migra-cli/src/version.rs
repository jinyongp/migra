//! Observed image bytes plus build-owner metadata. A local build has no signed
//! release manifest; none is synthesized from its version or source commit.
use migra_contracts::{
    Digest, Nullable, OpaqueId,
    cli::{ProductName, VersionData},
    codec::{CodecFailure, canonical_json},
    commands::CodecErrorCode,
    release::{ExactVersion, FullCommitId, NativeTarget, ProfileRef},
};

pub fn build_identity(executable_digest: [u8; 32]) -> Result<VersionData, CodecFailure> {
    let target = match env!("MIGRA_BUILD_TARGET") {
        "x86_64-unknown-linux-gnu" => NativeTarget::X86_64UnknownLinuxGnu,
        "aarch64-unknown-linux-gnu" => NativeTarget::Aarch64UnknownLinuxGnu,
        "x86_64-apple-darwin" => NativeTarget::X86_64AppleDarwin,
        "aarch64-apple-darwin" => NativeTarget::Aarch64AppleDarwin,
        "x86_64-pc-windows-msvc" => NativeTarget::X86_64PcWindowsMsvc,
        "aarch64-pc-windows-msvc" => NativeTarget::Aarch64PcWindowsMsvc,
        _ => return Err(CodecErrorCode::UnsupportedContract.into()),
    };
    let commit = env!("MIGRA_BUILD_COMMIT");
    if commit == "unavailable" {
        return Err(CodecErrorCode::UnresolvedSchema.into());
    }
    let profile = canonical_json(
        "migra/build-profile/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "kind": "migra.build-profile", "revision": 1,
            "target": env!("MIGRA_BUILD_TARGET"), "profile": env!("MIGRA_BUILD_PROFILE"),
            "version": env!("CARGO_PKG_VERSION"), "source_base_commit": commit,
            "source_tree_verified": false, "release_verified": false,
        }),
    )
    .map_err(|cause| CodecFailure::from(cause.code))?;
    use std::fmt::Write;
    let mut digest = String::from("sha256:");
    for byte in executable_digest {
        write!(&mut digest, "{byte:02x}").expect("String write");
    }
    Ok(VersionData {
        product: ProductName::Migra,
        version: ExactVersion(format!(
            "{}{}local",
            env!("CARGO_PKG_VERSION"),
            if env!("CARGO_PKG_VERSION").contains('+') {
                "."
            } else {
                "+"
            }
        )),
        target,
        release_manifest_ref: Nullable::Null,
        executable_digest: Digest(digest),
        source_commit: FullCommitId(commit.into()),
        build_profile: ProfileRef {
            id: OpaqueId("migra.build-profile".into()),
            revision: 1,
            digest: profile.digest,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_contracts::{
        commands::{CodecError, CommandKey, ContractCodec},
        protocol::ProtocolCodec,
        registry::BuiltinRegistry,
        *,
    };

    #[test]
    fn local_build_identity_is_schema_valid_and_does_not_claim_a_release() {
        let metadata = build_identity([0xab; 32]).unwrap();
        assert!(metadata.version.0.ends_with("local"));
        assert_eq!(
            metadata.executable_digest.0,
            format!("sha256:{}", "ab".repeat(32))
        );
        assert_eq!(metadata.release_manifest_ref, Nullable::Null);
        let registry = BuiltinRegistry::load(|cause| CodecError {
            code: cause.code,
            diagnostics: vec![],
        })
        .unwrap();
        let codec = ProtocolCodec::new(&registry);
        let key = CommandKey {
            executable: Program::Migra,
            path: vec!["version".into()],
        };
        let envelope = ResultEnvelope {
            api_version: 1,
            command: key.path.clone(),
            invocation_id: OpaqueId("inv-version".into()),
            request_id: Nullable::Null,
            outcome: CommandOutcome::Succeeded,
            effect_status: EffectStatus::None,
            condition_status: ConditionStatus::NotChecked,
            data: Nullable::Value(cli::CommandData::Version(Box::new(metadata))),
            diagnostics: vec![],
            next_actions: vec![],
        };
        let encoded = codec.encode_result(&key, &envelope).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert!(value["data"]["release_manifest_ref"].is_null());
    }
}
