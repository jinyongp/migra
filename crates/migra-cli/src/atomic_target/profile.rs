//! Materialize official profile artifacts from the exact verified release.
use super::*;
use crate::{build_artifacts as objects, environment_outcome::OperationContext};
use migra_contracts::{
    codec::CodecFailure,
    commands::{CodecError, ContractId, LockDocument},
    registry::BuiltinRegistry,
    release::ReleaseProfiles,
};
use migra_store::management::LocalManagementStore;

/// The payload schema id of `sqlite.migration.file` revision 1.
pub(crate) const EXTERNAL_FILE_PAYLOAD: &str = "sqlite.migration.file.payload";

pub(crate) async fn enroll<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    lock: &mut LockDocument,
    released: &ReleaseProfiles,
    operation: &c::OperationId,
    reporting: OperationContext<'_>,
) -> Result<(), PortError> {
    let OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let freeze = |kind, value| objects::freeze(registry, kind, value, publications);
    let invalid = || corrupt(publications);
    let conflict = || error(publications, ErrorCode::Conflict);
    let mut selected = Vec::new();
    // Built-in profiles that this exact release also lists.
    for entry in &crate::execution_profile::BUILTIN {
        let id = entry.profile_id;
        if let Some(declared) = released
            .reader_profiles
            .iter()
            .find(|profile| profile.id.0 == id)
        {
            let runtime = freeze(
                "migra.data",
                json!({"kind":"migra.builtin_profile","profile":id,"version":1}),
            )?;
            if declared.revision != 1 || declared.digest != runtime.artifact().digest {
                return Err(conflict());
            }
            selected.push((entry, runtime));
        }
    }
    if selected.is_empty() {
        return Ok(());
    }
    let payload = freeze(
        "migra.schema",
        serde_json::from_str(include_str!(
            "../../../migra-contracts/schemas/sqlite-transactional-v1.schema.json"
        ))
        .map_err(|_| invalid())?,
    )?;
    let payload_ref = w::SchemaRef {
        id: "sqlite.schema.transactional.payload".into(),
        revision: 1,
        digest: payload.artifact().digest.clone(),
    };
    let fixed_schema = |kind: &str| {
        let reference = registry
            .contract(&ContractId {
                kind: kind.into(),
                revision: 1,
            })
            .map_err(|_| invalid())?
            .clone();
        let artifact = freeze(
            "migra.schema",
            registry.schema_value(&reference).map_err(|_| invalid())?,
        )?;
        Ok::<_, PortError>((reference, artifact))
    };
    let (operation_ref, operation_schema) = fixed_schema("migra.operation")?;
    let (receipt_ref, receipt_schema) = fixed_schema("migra.plan_run_receipt")?;
    // Only profiles that run an external format's files carry this one.
    let file_schema = if selected
        .iter()
        .any(|(entry, _)| entry.external_file.is_some())
    {
        let artifact = freeze(
            "migra.schema",
            serde_json::from_str(crate::execution_profile::MIGRATION_FILE_SCHEMA)
                .map_err(|_| invalid())?,
        )?;
        let reference = w::SchemaRef {
            id: EXTERNAL_FILE_PAYLOAD.into(),
            revision: 1,
            digest: artifact.artifact().digest.clone(),
        };
        Some((reference, artifact))
    } else {
        None
    };
    for (reference, artifact) in [
        (&payload_ref, &payload),
        (&operation_ref, &operation_schema),
        (&receipt_ref, &receipt_schema),
    ]
    .into_iter()
    .chain(
        file_schema
            .as_ref()
            .map(|(reference, artifact)| (reference, artifact)),
    ) {
        let entry = d::ArtifactEntry {
            name: d::Name(reference.id.clone()),
            artifact: artifact.artifact().clone(),
        };
        if let Some(original) = lock
            .schemas
            .documents
            .iter()
            .find(|item| item.name == entry.name)
        {
            if original != &entry {
                return Err(conflict());
            }
        } else {
            lock.schemas.documents.push(entry);
        }
        if let Some(root) = lock
            .schemas
            .roots
            .iter()
            .find(|root| root.id == reference.id && root.revision == reference.revision)
        {
            if root != reference {
                return Err(conflict());
            }
        } else {
            lock.schemas.roots.push(reference.clone());
        }
    }
    let key = json!({"namespace":"sqlite.schema","name":"transactional","semantic_revision":1});
    let file_key = json!({"namespace":"sqlite.migration","name":"file","semantic_revision":1});
    let described = |key: &serde_json::Value, payload: &w::SchemaRef| {
        json!({"key":key,"payload_schema":payload,"roles":["execute"],"supports_atomic_group":false,
            "supports_batch_chunk":false,"supports_state_satisfaction":false,"recovery_schema":receipt_ref})
    };
    let mut profiles = Vec::new();
    for (entry, runtime) in &selected {
        let (adapter, id) = (entry.adapter_id, entry.profile_id);
        let capabilities = serde_json::to_value(entry.declarations()).map_err(|_| invalid())?;
        let mut operations = vec![described(&key, &payload_ref)];
        let mut keys = vec![key.clone()];
        if entry.external_file.is_some() {
            let (reference, _) = file_schema.as_ref().ok_or_else(invalid)?;
            operations.push(described(&file_key, reference));
            keys.push(file_key.clone());
        }
        let descriptor = freeze(
            "migra.adapter",
            json!({
                "adapter_id":adapter,"provider_id":"migra","package":runtime.artifact(),
                "roles":["inspect","execute","bootstrap","authority"],
                "operations":operations,
                "profiles":[{"profile_id":id,"runtime_manifest":runtime.artifact(),"operations":keys,"capabilities":capabilities,
                    "requirements":runtime.artifact()}],
            }),
        )?;
        let profile = d::FixedRuntimeProfileRef {
            adapter_id: OpaqueId(adapter.into()),
            profile_id: OpaqueId(id.into()),
            descriptor: descriptor.artifact().clone(),
            runtime_manifest: runtime.artifact().clone(),
        };
        if let Some(locked) = lock.profiles.iter().find(|locked| {
            locked.adapter_id == profile.adapter_id && locked.profile_id == profile.profile_id
        }) {
            if locked != &profile {
                return Err(conflict());
            }
        } else {
            lock.profiles.push(profile.clone());
        }
        profiles.push((profile, runtime, descriptor, entry.external_file.is_some()));
    }
    let mut registrations = vec![(
        migra_sqlite_schema::OPERATION,
        payload_ref.clone(),
        profiles
            .iter()
            .map(|(profile, ..)| profile.profile_id.clone())
            .collect::<Vec<_>>(),
    )];
    if let Some((reference, _)) = &file_schema {
        registrations.push((
            migra_sqlite_schema::external_file::OPERATION,
            reference.clone(),
            profiles
                .iter()
                .filter(|(.., runs_files)| *runs_files)
                .map(|(profile, ..)| profile.profile_id.clone())
                .collect(),
        ));
    }
    for (kind, payload_schema, members) in registrations {
        let mut registration = d::OperationRegistration {
            r#type: d::Name(kind.into()),
            version: d::PositiveInt(1),
            schema: operation_ref.clone(),
            payload_schema,
            profiles: vec![],
            required_capabilities: vec![],
        };
        let original = lock.operations.iter_mut().find(|entry| {
            entry.r#type == registration.r#type && entry.version == registration.version
        });
        if let Some(original) = original.as_ref() {
            if original.schema != registration.schema
                || original.payload_schema != registration.payload_schema
                || !original.required_capabilities.is_empty()
            {
                return Err(conflict());
            }
            registration.profiles.clone_from(&original.profiles);
        }
        for member in members {
            if !registration.profiles.contains(&member) {
                registration.profiles.push(member);
            }
        }
        // The core lock turns profile membership into an ordered set.
        registration
            .profiles
            .sort_by(|left, right| left.0.cmp(&right.0));
        if let Some(original) = original {
            *original = registration;
        } else {
            lock.operations.push(registration);
        }
    }
    for item in [&payload, &operation_schema, &receipt_schema]
        .into_iter()
        .chain(file_schema.as_ref().map(|(_, artifact)| artifact))
    {
        objects::publish(
            stores,
            registry,
            operation,
            item,
            call,
            publications,
            progress,
        )
        .await?;
    }
    for (_, runtime, descriptor, _) in profiles {
        for item in [runtime, &descriptor] {
            objects::publish(
                stores,
                registry,
                operation,
                item,
                call,
                publications,
                progress,
            )
            .await?;
        }
    }
    Ok(())
}
