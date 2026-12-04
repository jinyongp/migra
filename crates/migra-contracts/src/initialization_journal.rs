//! Native initialization journal addressing and bounded original-meaning checks.
//! Slot IDs locate a runtime record; they confer no ownership or authorization.
use crate::{
    OpaqueId,
    codec::{self, JsonBoundaryError},
    commands::CodecErrorCode,
    storage::{CatalogViewKind, ProjectInitializationReservation, StorageRequestDocument},
};
pub const INTENT_DOMAIN: &str = "migra/project-init-intent/1/jcs-rfc8785-v1";
pub const FILES_DOMAIN: &str = "migra/project-init-files/1/jcs-rfc8785-v1";
pub const LOCK_REFERENCE: &str = "migra.lock";
pub const CATALOG_REFERENCE: &str = "migra.catalog";
pub const CREATION_REFERENCE: &str = "migra.creation";

/// Derive the shared runtime owner address from an already admitted local root.
pub fn local_host_id(
    uid: u32,
    device: u64,
    inode: u64,
    birthtime: u64,
) -> Result<OpaqueId, JsonBoundaryError> {
    let document = codec::canonical_json(
        "migra/local-host-identity/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "effective_uid": uid.to_string(),
            "device": device.to_string(), "inode": inode.to_string(),
            "birthtime_ns": birthtime.to_string()
        }),
    )?;
    Ok(OpaqueId(format!("local-host:{}", &document.digest.0[7..])))
}

pub fn local_runtime_creation(host: &str) -> Result<OpaqueId, JsonBoundaryError> {
    let document = codec::canonical_json(
        "migra/local-runtime-create/1/jcs-rfc8785-v1",
        &serde_json::json!({"host_id": host}),
    )?;
    Ok(OpaqueId(format!(
        "runtime-create:{}",
        &document.digest.0[7..]
    )))
}

/// The runtime directory and the Windows account must both match on reopen.
pub fn windows_local_host_id(
    owner_sid: &[u8],
    volume_serial: u64,
    file_id: [u8; 16],
    creation_time: u64,
) -> Result<OpaqueId, JsonBoundaryError> {
    let document = codec::canonical_json(
        "migra/windows-local-host-identity/1/jcs-rfc8785-v1",
        &serde_json::json!({
            "owner_sid": owner_sid,
            "volume_serial": volume_serial.to_string(),
            "file_id": file_id,
            "creation_time": creation_time.to_string(),
        }),
    )?;
    Ok(OpaqueId(format!("local-host:{}", &document.digest.0[7..])))
}

/// Host-local placement only. Opaque project IDs are never interpreted as paths.
pub fn project_catalog_location(
    project_id: &OpaqueId,
) -> Result<crate::storage::CatalogLocation, JsonBoundaryError> {
    if !identity(&project_id.0) {
        return Err(invalid());
    }
    let filename = codec::canonical_json(
        "migra/local-project-catalog/1/jcs-rfc8785-v1",
        &serde_json::json!({"project_id":project_id}),
    )?;
    Ok(crate::storage::CatalogLocation {
        root_locator: OpaqueId("local-state".into()),
        relative_name: format!("project-{}.sqlite", &filename.digest.0[7..]),
    })
}

/// Stable subordinate operation addressing only; no publication/authority proof.
pub fn publication_operation(
    parent: &OpaqueId,
    artifact: &crate::ArtifactRef,
    phase: &str,
) -> Result<OpaqueId, JsonBoundaryError> {
    if !identity(&parent.0)
        || !matches!(
            phase,
            "upload"
                | "publication"
                | "creation-upload"
                | "creation-publication"
                | "project-references"
        )
        || artifact.kind.len() > 4096
        || artifact.byte_length.0.len() > 20
        || artifact.digest.0.len() != 71
    {
        return Err(invalid());
    }
    crate::raw_core::artifact(artifact).map_err(|_| invalid())?;
    let document = codec::canonical_json(
        "migra/init-asset-operation/1/jcs-rfc8785-v1",
        &serde_json::json!({"operation_id":parent,"artifact":artifact,"phase":phase}),
    )?;
    Ok(OpaqueId(format!("init-asset:{}", &document.digest.0[7..])))
}

/// Identifier derivation only; the host must register the actual native source
/// incarnation. Possessing either opaque string grants no worktree authority.
pub fn local_worktree_id(
    source_root: &crate::OpaqueId,
) -> Result<crate::OpaqueId, JsonBoundaryError> {
    if !identity(&source_root.0) {
        return Err(invalid());
    }
    let document = crate::codec::canonical_json(
        "migra/local-worktree/1/jcs-rfc8785-v1",
        &serde_json::json!({"source_root":source_root.0}),
    )?;
    Ok(crate::OpaqueId(format!(
        "local-worktree:{}",
        &document.digest.0[7..]
    )))
}

/// Complete pre-allocation intent. Session/clock/output preferences and proposed
/// project/operation IDs do not participate; the registered host/source do.
pub fn intent(
    runtime: &CatalogViewKind,
    source_root: &OpaqueId,
    request_id: &OpaqueId,
    requested_project_id: Option<&OpaqueId>,
    name: Option<&str>,
    template_profile: &crate::ArtifactRef,
) -> Result<crate::commands::CanonicalDocument, JsonBoundaryError> {
    source_slot(runtime, source_root)?;
    if !identity(&request_id.0)
        || requested_project_id.is_some_and(|id| !identity(&id.0))
        || name.is_some_and(|value| value.is_empty() || value.len() > 4096 || value.contains('\0'))
        || template_profile.kind.len() > 4096
        || template_profile.digest.0.len() != 71
        || template_profile.byte_length.0.len() > 20
    {
        return Err(invalid());
    }
    crate::raw_core::artifact(template_profile).map_err(|_| invalid())?;
    codec::canonical_json(
        INTENT_DOMAIN,
        &serde_json::json!({"command":"init","runtime":runtime,"source_root":source_root,"request_id":request_id,"requested_project_id":requested_project_id,"name":name,"template_profile":template_profile}),
    )
}

/// Bind the selected original mapping/revision and ordered, absent-only file
/// recipe. Blob identities bind exact raw bytes, including comments. This is
/// canonical meaning only; native journal selection remains a separate effect.
pub fn files_meaning(
    reservation: &ProjectInitializationReservation,
    revision: &crate::Revision,
    files: &[crate::storage::SourceFileWrite],
) -> Result<crate::commands::CanonicalDocument, JsonBoundaryError> {
    validate(reservation)?;
    if !identity(&revision.0) || files.is_empty() || files.len() > 32 {
        return Err(invalid());
    }
    let mut paths = std::collections::BTreeSet::new();
    let mut total = 0u64;
    for file in files {
        if !matches!(file.expected, crate::storage::ExpectedRevision::Absent {})
            || file.path.segments.is_empty()
            || file.path.segments.len() > 32
            || file.path.segments.iter().any(|part| part.len() > 255)
            || file.content.digest.0.len() != 71
            || file.content.byte_length.0.len() > 20
            || !paths.insert(&file.path.segments)
        {
            return Err(invalid());
        }
        let blob = crate::raw_core::blob(&file.content).map_err(|_| invalid())?;
        total = total.checked_add(blob.byte_length).ok_or_else(invalid)?;
        if total > 16 * 1024 * 1024 {
            return Err(JsonBoundaryError {
                code: CodecErrorCode::ResourceLimit,
                line: 0,
                column: 0,
            });
        }
        crate::storage_codec::validate_source_file_write(
            &serde_json::to_value(file).map_err(|_| invalid())?,
        )?;
    }
    let value = serde_json::json!({"reservation":reservation,"reservation_revision":revision,"files":files});
    let document = codec::canonical_json(FILES_DOMAIN, &value)?;
    if document.bytes.len() > 1_048_576 {
        return Err(JsonBoundaryError {
            code: CodecErrorCode::ResourceLimit,
            line: 0,
            column: 0,
        });
    }
    Ok(document)
}

fn invalid() -> JsonBoundaryError {
    JsonBoundaryError {
        code: CodecErrorCode::InvalidValue,
        line: 0,
        column: 0,
    }
}
fn identity(value: &str) -> bool {
    !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
}

/// One slot per independently registered source root in an opened host runtime.
/// Request/name/proposed IDs and changing build/policy artifacts are excluded:
/// a new request or CLI upgrade cannot acquire a second slot for the same root.
pub fn source_slot(
    runtime: &CatalogViewKind,
    source_root: &OpaqueId,
) -> Result<OpaqueId, JsonBoundaryError> {
    let CatalogViewKind::Runtime { owner } = runtime else {
        return Err(invalid());
    };
    if !identity(&owner.0) || !identity(&source_root.0) {
        return Err(invalid());
    }
    let canonical = codec::canonical_json(
        "migra/project-init-slot/1/jcs-rfc8785-v1",
        &serde_json::json!({"runtime":runtime,"source_root":source_root}),
    )?;
    Ok(OpaqueId(format!(
        "init-root:{}",
        canonical
            .digest
            .0
            .strip_prefix("sha256:")
            .ok_or_else(invalid)?
    )))
}

pub fn validate(reservation: &ProjectInitializationReservation) -> Result<(), JsonBoundaryError> {
    if reservation.intent_digest.0.len() != 71 {
        return Err(invalid());
    }
    for value in [
        &reservation.request_id.0,
        &reservation.operation_id.0,
        &reservation.project_id.0,
        &reservation.source_root.0,
    ] {
        if !identity(value) {
            return Err(invalid());
        }
    }
    if reservation
        .requested_project_id
        .as_ref()
        .is_some_and(|id| !identity(&id.0) || id != &reservation.project_id)
        || reservation
            .name
            .as_ref()
            .is_some_and(|name| name.is_empty() || name.len() > 4096 || name.contains('\0'))
    {
        return Err(invalid());
    }
    for reference in [&reservation.host_authority, &reservation.template_profile] {
        if !identity(&reference.kind)
            || reference.digest.0.len() > 4096
            || reference.byte_length.0.len() > 20
        {
            return Err(invalid());
        }
    }
    let document = serde_json::to_value(StorageRequestDocument::ProjectInitialization {
        reservation: reservation.clone(),
    })
    .map_err(|_| invalid())?;
    crate::storage_codec::validate_storage_request(&document)
}

/// Compare every stable request field, preserving the winning proposed IDs and
/// its original host authority. Neither a fresh proposal nor a changed current
/// host descriptor rewrites an already selected mapping.
pub fn same_intent(
    original: &ProjectInitializationReservation,
    proposed: &ProjectInitializationReservation,
) -> bool {
    original.request_id == proposed.request_id
        && original.intent_digest == proposed.intent_digest
        && original.source_root == proposed.source_root
        && original.template_profile == proposed.template_profile
        && original.requested_project_id == proposed.requested_project_id
        && original.name == proposed.name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ArtifactRef, UInt64Decimal, storage_codec};
    #[test]
    fn project_catalog_placement_preserves_existing_addresses_and_never_uses_id_as_path() {
        let location = project_catalog_location(&OpaqueId("project-A".into())).unwrap();
        assert_eq!(location.root_locator.0, "local-state");
        assert_eq!(
            location.relative_name,
            "project-3970890049e668472fc65cb7b739bc8ec276d894d46e811525cd323ee7017653.sqlite"
        );
        let unusual = project_catalog_location(&OpaqueId("../../고객/project".into())).unwrap();
        assert!(!unusual.relative_name.contains('/'));
        assert_eq!(unusual.relative_name.len(), 79);
        assert!(project_catalog_location(&OpaqueId("bad\0id".into())).is_err());
    }
    #[test]
    fn local_worktree_context_identity_is_stable_distinct_and_not_an_authority_claim() {
        let source = OpaqueId("registered-native-source".into());
        let original = local_worktree_id(&source).unwrap();
        assert_eq!(local_worktree_id(&source).unwrap(), original);
        assert_ne!(original, source);
        assert_ne!(
            local_worktree_id(&OpaqueId("another-native-source".into())).unwrap(),
            original
        );
        assert!(local_worktree_id(&OpaqueId(String::new())).is_err());
        assert!(local_worktree_id(&OpaqueId("invalid\nsource".into())).is_err());
    }
    fn proposal() -> ProjectInitializationReservation {
        let profile = ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: codec::sha256(b"fixed-profile"),
            byte_length: UInt64Decimal("13".into()),
        };
        ProjectInitializationReservation {
            request_id: OpaqueId("request".into()),
            intent_digest: codec::sha256(b"original-meaning"),
            operation_id: OpaqueId("proposed-operation".into()),
            project_id: OpaqueId("proposed-project".into()),
            source_root: OpaqueId("native-root-identity".into()),
            host_authority: profile.clone(),
            template_profile: profile,
            requested_project_id: None,
            name: Some("custom/고객 A".into()),
        }
    }
    #[test]
    fn slots_are_scoped_to_runtime_and_registered_root() {
        let runtime = CatalogViewKind::Runtime {
            owner: OpaqueId("host-one".into()),
        };
        let root = OpaqueId("native-root-one".into());
        let first = source_slot(&runtime, &root).unwrap();
        assert_eq!(first, source_slot(&runtime, &root).unwrap());
        assert_eq!(first.0.len(), "init-root:".len() + 64);
        assert!(
            first
                .0
                .strip_prefix("init-root:")
                .unwrap()
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_ne!(
            first,
            source_slot(&runtime, &OpaqueId("native-root-two".into())).unwrap()
        );
        assert_ne!(
            first,
            source_slot(
                &CatalogViewKind::Runtime {
                    owner: OpaqueId("host-two".into())
                },
                &root
            )
            .unwrap()
        );
        assert!(
            source_slot(
                &CatalogViewKind::Project {
                    project_id: OpaqueId("host-one".into())
                },
                &root
            )
            .is_err()
        );
        assert!(source_slot(&runtime, &OpaqueId("\n".into())).is_err());
    }
    #[test]
    fn original_intent_never_uses_fresh_proposed_ids_or_current_host_descriptor() {
        let original = proposal();
        let mut next = original.clone();
        next.project_id = OpaqueId("another-proposal".into());
        next.operation_id = OpaqueId("another-operation".into());
        next.host_authority.digest = codec::sha256(b"new-host-profile");
        validate(&original).unwrap();
        validate(&next).unwrap();
        assert!(same_intent(&original, &next));
        let mut changed = next.clone();
        changed.request_id = OpaqueId("other-request".into());
        assert!(!same_intent(&original, &changed));
        let mut changed = next.clone();
        changed.intent_digest = codec::sha256(b"different-meaning");
        assert!(!same_intent(&original, &changed));
        let mut changed = next.clone();
        changed.template_profile.digest = codec::sha256(b"different-template");
        assert!(!same_intent(&original, &changed));
        let mut changed = next.clone();
        changed.source_root = OpaqueId("another-root".into());
        assert!(!same_intent(&original, &changed));
        let mut changed = next.clone();
        changed.name = Some("custom/고객 a".into());
        assert!(!same_intent(&original, &changed));
        let mut changed = next;
        changed.requested_project_id = Some(changed.project_id.clone());
        assert!(!same_intent(&original, &changed));
    }
    #[test]
    fn fixed_reservation_schema_rejects_inconsistent_or_unbounded_inputs() {
        let original = proposal();
        validate(&original).unwrap();
        let mut wrong = original.clone();
        wrong.requested_project_id = Some(OpaqueId("different-project".into()));
        assert!(validate(&wrong).is_err());
        let mut wrong = original.clone();
        wrong.name = Some("a".repeat(4097));
        assert!(validate(&wrong).is_err());
        let mut wrong = original.clone();
        wrong.intent_digest.0 = "sha256:bad".into();
        assert!(validate(&wrong).is_err());
        let mut wrong = original.clone();
        wrong.source_root = OpaqueId("".into());
        assert!(validate(&wrong).is_err());
        let mut value = serde_json::to_value(StorageRequestDocument::ProjectInitialization {
            reservation: original,
        })
        .unwrap();
        storage_codec::validate_storage_request(&value).unwrap();
        value["reservation"]["grant_create_project"] = serde_json::json!(true);
        assert!(storage_codec::validate_storage_request(&value).is_err());
        assert!(serde_json::from_value::<StorageRequestDocument>(value).is_err());
    }

    fn files() -> Vec<crate::storage::SourceFileWrite> {
        ["migra.toml", "notes.txt"]
            .into_iter()
            .map(|name| crate::storage::SourceFileWrite {
                path: crate::storage::SourcePath {
                    segments: vec![name.into()],
                },
                content: crate::BlobRef {
                    digest: codec::sha256(name.as_bytes()),
                    byte_length: UInt64Decimal(name.len().to_string()),
                },
                expected: crate::storage::ExpectedRevision::Absent {},
            })
            .collect()
    }
    #[test]
    fn file_recipe_binds_original_mapping_revision_order_and_exact_raw_content() {
        let original = proposal();
        let revision = crate::Revision("original-revision".into());
        let files = files();
        let expected = files_meaning(&original, &revision, &files).unwrap().digest;
        assert_eq!(
            expected,
            files_meaning(&original, &revision, &files).unwrap().digest
        );
        assert_ne!(
            expected,
            files_meaning(
                &original,
                &crate::Revision("changed-revision".into()),
                &files
            )
            .unwrap()
            .digest
        );
        let mut changed = files.clone();
        changed.reverse();
        assert_ne!(
            expected,
            files_meaning(&original, &revision, &changed)
                .unwrap()
                .digest
        );
        let mut changed = files.clone();
        changed[0].content.digest = codec::sha256(b"# changed comment\n");
        assert_ne!(
            expected,
            files_meaning(&original, &revision, &changed)
                .unwrap()
                .digest
        );
        let mut mapping = original;
        mapping.operation_id = OpaqueId("another-selected-operation".into());
        assert_ne!(
            expected,
            files_meaning(&mapping, &revision, &files).unwrap().digest
        );
    }
    #[test]
    fn file_recipe_refuses_overwrite_duplicate_or_unsafe_paths_and_excessive_width() {
        let original = proposal();
        let revision = crate::Revision("original-revision".into());
        let valid = files();
        let mut changed = valid.clone();
        changed[0].expected = crate::storage::ExpectedRevision::Exact {
            revision: revision.clone(),
        };
        assert!(files_meaning(&original, &revision, &changed).is_err());
        let mut changed = valid.clone();
        changed[1].path = changed[0].path.clone();
        assert!(files_meaning(&original, &revision, &changed).is_err());
        let mut changed = valid.clone();
        changed[0].path.segments = vec!["..".into(), "outside".into()];
        assert!(files_meaning(&original, &revision, &changed).is_err());
        let mut changed = valid.clone();
        changed[0].path.segments = vec!["x".repeat(256)];
        assert!(files_meaning(&original, &revision, &changed).is_err());
        assert!(files_meaning(&original, &revision, &[]).is_err());
        assert!(files_meaning(&original, &revision, &vec![valid[0].clone(); 33]).is_err());
    }
    #[test]
    fn stored_original_recipe_is_closed_and_contains_the_full_ordered_input() {
        let reservation = proposal();
        let revision = crate::Revision("original-revision".into());
        let files = files();
        let digest = files_meaning(&reservation, &revision, &files)
            .unwrap()
            .digest;
        let recipe = crate::storage::ProjectInitializationFileRecipe {
            reservation,
            reservation_revision: revision,
            bound_meaning_digest: digest,
            files,
        };
        let document = StorageRequestDocument::ProjectInitializationFiles {
            recipe: recipe.clone(),
        };
        let mut encoded = serde_json::to_value(&document).unwrap();
        crate::storage_codec::validate_storage_request(&encoded).unwrap();
        let restored: StorageRequestDocument = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(restored, document);
        encoded["recipe"]["regenerate_with_current_template"] = serde_json::json!(true);
        assert!(crate::storage_codec::validate_storage_request(&encoded).is_err());
        let mut huge = recipe.files.clone();
        huge[0].content.byte_length = UInt64Decimal("16777217".into());
        assert!(matches!(
            files_meaning(&recipe.reservation, &recipe.reservation_revision, &huge),
            Err(JsonBoundaryError {
                code: CodecErrorCode::ResourceLimit,
                ..
            })
        ));
        huge[0].content.byte_length = UInt64Decimal("18446744073709551616".into());
        assert!(files_meaning(&recipe.reservation, &recipe.reservation_revision, &huge).is_err());
    }
    #[test]
    fn preallocation_intent_covers_every_stable_root_request_argument() {
        let runtime = CatalogViewKind::Runtime {
            owner: OpaqueId("host".into()),
        };
        let original = proposal();
        let digest = intent(
            &runtime,
            &original.source_root,
            &original.request_id,
            None,
            original.name.as_deref(),
            &original.template_profile,
        )
        .unwrap()
        .digest;
        assert_eq!(
            digest,
            intent(
                &runtime,
                &original.source_root,
                &original.request_id,
                None,
                original.name.as_deref(),
                &original.template_profile
            )
            .unwrap()
            .digest
        );
        for changed in [
            intent(
                &CatalogViewKind::Runtime {
                    owner: OpaqueId("other-host".into()),
                },
                &original.source_root,
                &original.request_id,
                None,
                original.name.as_deref(),
                &original.template_profile,
            ),
            intent(
                &runtime,
                &OpaqueId("other-root".into()),
                &original.request_id,
                None,
                original.name.as_deref(),
                &original.template_profile,
            ),
            intent(
                &runtime,
                &original.source_root,
                &OpaqueId("other-request".into()),
                None,
                original.name.as_deref(),
                &original.template_profile,
            ),
            intent(
                &runtime,
                &original.source_root,
                &original.request_id,
                Some(&OpaqueId("requested-project".into())),
                original.name.as_deref(),
                &original.template_profile,
            ),
            intent(
                &runtime,
                &original.source_root,
                &original.request_id,
                None,
                Some("other-name"),
                &original.template_profile,
            ),
        ] {
            assert_ne!(digest, changed.unwrap().digest);
        }
        let mut template = original.template_profile.clone();
        template.digest = codec::sha256(b"other-template");
        assert_ne!(
            digest,
            intent(
                &runtime,
                &original.source_root,
                &original.request_id,
                None,
                original.name.as_deref(),
                &template
            )
            .unwrap()
            .digest
        );
        let encoded = intent(
            &runtime,
            &original.source_root,
            &original.request_id,
            None,
            None,
            &template,
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&encoded.bytes).unwrap();
        assert!(value.get("operation_id").is_none());
        assert!(value.get("project_id").is_none());
        assert!(value.get("invocation_id").is_none());
    }
}
