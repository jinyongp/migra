use migra_platform::{
    NativeConformanceRequirement, NativeFileEvidence, NativeObjectKey, NativePath,
    REQUIRED_NATIVE_CONFORMANCE, REQUIRED_RELATIVE_PATH_REJECTIONS, RelativePath,
    RelativePathRejection,
};
use serde_json::json;

#[test]
fn native_paths_preserve_non_unicode_units_without_transcoding() {
    let unix = json!({"encoding":"unix","bytes":[255,128,97]});
    let windows = json!({"encoding":"windows","utf16":[55296,97]});
    assert_eq!(
        serde_json::from_value::<NativePath>(unix.clone()).unwrap(),
        NativePath::Unix {
            bytes: vec![255, 128, 97]
        }
    );
    assert_eq!(
        serde_json::from_value::<NativePath>(windows.clone()).unwrap(),
        NativePath::Windows {
            utf16: vec![55296, 97]
        }
    );
    assert_eq!(
        serde_json::to_value(serde_json::from_value::<NativePath>(unix.clone()).unwrap()).unwrap(),
        unix
    );
    assert_eq!(
        serde_json::to_value(serde_json::from_value::<NativePath>(windows.clone()).unwrap())
            .unwrap(),
        windows
    );
}

#[test]
fn evidence_requires_generation_marker_hash_and_content_hash() {
    let value = json!({
        "profile_id":[1],
        "object_key":{"kind":"posix","device":5,"inode":12,"birthtime_ns":null},
        "managed_generation":[7],
        "marker_relative":{"segments":[{"encoding":"unix","bytes":[109]}]},
        "marker_sha256":vec![0;32],
        "content_sha256":vec![1;32],
        "byte_length":42
    });
    let evidence: NativeFileEvidence = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(evidence.byte_length, 42);
    for required in [
        "managed_generation",
        "marker_relative",
        "marker_sha256",
        "content_sha256",
    ] {
        let mut incomplete = value.clone();
        incomplete.as_object_mut().unwrap().remove(required);
        assert!(
            serde_json::from_value::<NativeFileEvidence>(incomplete).is_err(),
            "{required}"
        );
    }
}

#[test]
fn native_object_identity_retains_distinct_os_shapes() {
    let key = NativeObjectKey::Windows {
        volume_serial: 6,
        file_id: [3; 16],
    };
    let value = serde_json::to_value(&key).unwrap();
    assert_eq!(value["kind"], "windows");
    assert_eq!(value["file_id"].as_array().unwrap().len(), 16);
    assert_eq!(
        serde_json::from_value::<NativeObjectKey>(value).unwrap(),
        key
    );
    assert!(
        serde_json::from_value::<NativeObjectKey>(
            json!({"kind":"windows","volume_serial":6,"file_id":[1,2]})
        )
        .is_err()
    );
}

#[test]
fn malformed_shapes_and_unknown_wire_fields_are_rejected() {
    for invalid in [
        json!({"encoding":"unix","bytes":[256]}),
        json!({"encoding":"windows","utf16":[65536]}),
        json!({"encoding":"unix","bytes":[97],"utf16":[97]}),
        json!({"encoding":"utf8","bytes":[97]}),
    ] {
        assert!(serde_json::from_value::<NativePath>(invalid).is_err());
    }
    assert!(serde_json::from_value::<RelativePath>(json!({"segments":[],"root":"/"})).is_err());
    assert!(
        serde_json::from_value::<NativeObjectKey>(
            json!({"kind":"posix","device":1,"inode":2,"birthtime_ns":null,"handle":4})
        )
        .is_err()
    );
}

#[test]
fn native_layer_has_no_internal_crate_dependencies_or_provider_bodies() {
    let manifest = include_str!("../Cargo.toml");
    let source = include_str!("../src/lib.rs");
    assert!(!manifest.contains("path ="));
    assert!(!source.contains("std::fs"));
    assert!(!source.contains("std::process"));
    assert!(!source.contains("impl FsPlatform"));
    assert!(!source.contains("impl ProcessPlatform"));
    assert!(!source.contains("impl IpcPlatform"));
}

#[test]
fn destructive_and_process_safety_obligations_are_retained() {
    for obligation in [
        NativeConformanceRequirement::RemoveRequiresSameManagedIncarnation,
        NativeConformanceRequirement::DropDoesNotRollbackKillOrResolveEffects,
        NativeConformanceRequirement::MayHaveMutatedIsNotRetrySafe,
        NativeConformanceRequirement::LaunchBindsExactVerifiedExecutableBytes,
        NativeConformanceRequirement::StopOrExitDoesNotProveExternalEffectCancellation,
        NativeConformanceRequirement::IpcValidatesAclAndNativePeerIdentity,
    ] {
        assert!(REQUIRED_NATIVE_CONFORMANCE.contains(&obligation));
    }
    for rejection in [
        RelativePathRejection::ParentDirectory,
        RelativePathRejection::MixedNativeEncoding,
        RelativePathRejection::AlternateDataStream,
        RelativePathRejection::NormalizationCollision,
    ] {
        assert!(REQUIRED_RELATIVE_PATH_REJECTIONS.contains(&rejection));
    }
}
