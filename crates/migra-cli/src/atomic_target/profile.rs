//! Materialize official profile artifacts from the exact verified release.
use super::*;
use crate::{build_artifacts as objects, environment_outcome::OperationContext};
use migra_adapter_postgres::payload::PayloadClass;
use migra_contracts::{
    codec::CodecFailure,
    commands::{CodecError, ContractId, LockDocument},
    protocol::FrozenProtocolArtifact,
    registry::BuiltinRegistry,
    release::ReleaseProfiles,
};
use migra_store::management::LocalManagementStore;

/// The payload schema id of `sqlite.migration.file` revision 1.
pub(crate) const EXTERNAL_FILE_PAYLOAD: &str = "sqlite.migration.file.payload";

/// One operation type and the schema its payloads follow.
struct Payload {
    kind: &'static str,
    reference: w::SchemaRef,
    document: FrozenProtocolArtifact,
    supports_atomic_group: bool,
}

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
    let mut selected = Vec::new();
    // Native profiles that this exact release also lists.
    for entry in crate::execution_profile::enrollments() {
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
                return Err(conflict(publications, "lock.release-identity"));
            }
            selected.push((entry, runtime));
        }
    }
    if selected.is_empty() {
        return Ok(());
    }
    // The payload schema of every operation that a selected profile runs.
    let mut payloads = Vec::new();
    for (kind, id, supports_atomic_group, document) in [
        (
            migra_sqlite_schema::OPERATION,
            "sqlite.schema.transactional.payload",
            false,
            serde_json::from_str(include_str!(
                "../../../migra-contracts/schemas/sqlite-transactional-v1.schema.json"
            ))
            .map_err(|_| invalid())?,
        ),
        (
            migra_sqlite_schema::external_file::OPERATION,
            EXTERNAL_FILE_PAYLOAD,
            false,
            serde_json::from_str(crate::execution_profile::MIGRATION_FILE_SCHEMA)
                .map_err(|_| invalid())?,
        ),
        (
            crate::execution_profile::POSTGRES_SCHEMA,
            "postgresql.schema.transactional.payload",
            true,
            PayloadClass::Transactional
                .document()
                .map_err(|_| invalid())?
                .clone(),
        ),
        (
            w::postgres::MIGRATION_FILES,
            "postgresql.migration.files.payload",
            false,
            serde_json::from_str(w::postgres::MIGRATION_FILES_SCHEMA).map_err(|_| invalid())?,
        ),
    ] {
        if selected
            .iter()
            .any(|(entry, _)| entry.operations.contains(&kind))
        {
            let document = freeze("migra.schema", document)?;
            let reference = w::SchemaRef {
                id: id.into(),
                revision: 1,
                digest: document.artifact().digest.clone(),
            };
            payloads.push(Payload {
                kind,
                reference,
                document,
                supports_atomic_group,
            });
        }
    }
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
    // Published locks list the first payload before the two shared schemas.
    let mut schemas: Vec<_> = payloads
        .iter()
        .map(|payload| (&payload.reference, &payload.document))
        .collect();
    schemas.splice(
        1..1,
        [
            (&operation_ref, &operation_schema),
            (&receipt_ref, &receipt_schema),
        ],
    );
    for (reference, artifact) in &schemas {
        let (reference, artifact) = (*reference, *artifact);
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
                return Err(conflict(publications, "lock.schema-identity"));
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
                return Err(conflict(publications, "lock.schema-identity"));
            }
        } else {
            lock.schemas.roots.push(reference.clone());
        }
    }
    let mut profiles = Vec::new();
    for (entry, runtime) in &selected {
        let (adapter, id) = (entry.adapter_id, entry.profile_id);
        let capabilities = serde_json::to_value(&entry.capabilities).map_err(|_| invalid())?;
        let (mut operations, mut keys) = (Vec::new(), Vec::new());
        for kind in &entry.operations {
            let payload = payloads
                .iter()
                .find(|payload| payload.kind == *kind)
                .ok_or_else(invalid)?;
            let (namespace, name) = kind.rsplit_once('.').ok_or_else(invalid)?;
            let key = json!({"namespace":namespace,"name":name,"semantic_revision":1});
            operations.push(json!({"key":key,"payload_schema":payload.reference,"roles":["execute"],
                "supports_atomic_group":payload.supports_atomic_group,
                "supports_batch_chunk":false,"supports_state_satisfaction":false,"recovery_schema":receipt_ref}));
            keys.push(key);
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
                return Err(conflict(publications, "lock.profile-identity"));
            }
        } else {
            lock.profiles.push(profile.clone());
        }
        profiles.push((runtime, descriptor));
    }
    for payload in &payloads {
        let mut registration = d::OperationRegistration {
            r#type: d::Name(payload.kind.into()),
            version: d::PositiveInt(1),
            schema: operation_ref.clone(),
            payload_schema: payload.reference.clone(),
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
                return Err(conflict(publications, "lock.operation-identity"));
            }
            registration.profiles.clone_from(&original.profiles);
        }
        for (entry, _) in &selected {
            let member = OpaqueId(entry.profile_id.into());
            if entry.operations.contains(&payload.kind) && !registration.profiles.contains(&member)
            {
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
    for (_, item) in schemas {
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
    for (runtime, descriptor) in profiles {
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
