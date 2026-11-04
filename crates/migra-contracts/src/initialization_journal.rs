//! Native initialization journal addressing and bounded original-meaning checks.
//! Slot IDs locate a runtime record; they confer no ownership or authorization.
use crate::{
    OpaqueId,
    codec::{self, JsonBoundaryError},
    commands::CodecErrorCode,
    storage::{CatalogViewKind, ProjectInitializationReservation, StorageRequestDocument},
};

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
}
