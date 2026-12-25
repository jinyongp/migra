//! Owner-bound runtime catalog for installed exact releases. The record is
//! visible only after verified files and their ownership record are durable.
mod activation;
use crate::{
    NativeInstallRequest, NativeMaterializationError, ReleaseContext, VerifiedReleaseToken,
    materialize_native_release,
    native_materialization::{
        SnapshotReader, context, digest, installation_name, length, relative, stage_member,
    },
};
#[cfg(windows)]
pub use activation::SelectedProgram;
pub use activation::{ActivationRequest, NativeActivation};
use migra_catalog::{
    Absent, CatalogBudget, CatalogContext, CatalogCreateRequest, CatalogOpen, CatalogOpenRequest,
    CatalogReadRequest, CatalogScanRequest, CatalogTransaction, CatalogView,
    profile::BuiltinCatalogProfile,
    sqlite::{SqliteView, native::SqliteCatalog},
};
use migra_contracts::{
    ArtifactRef, BlobRef, Digest, OpaqueId, Revision, SchemaRef, UInt64Decimal,
    codec::{canonical_json, sha256},
    initialization_journal::local_runtime_creation,
    raw_core,
    release::*,
    storage::*,
    storage_codec::{MATERIALIZATION_MARKER_DOMAIN, retained_object_name},
};
use migra_core::OperationId;
#[cfg(unix)]
use migra_platform::unix::catalog::ManagedDirectory;
#[cfg(windows)]
use migra_platform::windows::catalog::ManagedDirectory;
use migra_platform::{
    FsMutation, NativeDurability, NativeObjectKey, PlatformContext, PlatformError,
    PlatformErrorCode, ReadOpen, RootMode, read_only::ReadOnlyTypes,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeSet, io::Read, path::Path, sync::Arc};

#[derive(Debug)]
pub enum InstallCatalogError {
    Native(PlatformErrorCode),
    Catalog(CatalogErrorCode),
    Materialization(NativeMaterializationError),
    Conflict,
    Unavailable,
    Integrity,
    Unknown {
        operation_id: OpaqueId,
        reconcile_key: String,
    },
}
use InstallCatalogError as Error;

impl From<PlatformError> for Error {
    fn from(cause: PlatformError) -> Self {
        Self::Native(cause.code)
    }
}
impl From<CatalogError> for Error {
    fn from(cause: CatalogError) -> Self {
        Self::Catalog(cause.code)
    }
}
impl From<NativeMaterializationError> for Error {
    fn from(cause: NativeMaterializationError) -> Self {
        Self::Materialization(cause)
    }
}

pub struct InstallCatalog {
    state: Arc<ManagedDirectory>,
    host: OpaqueId,
    view: SqliteView,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Installed {
    installation_id: OpaqueId,
    version: ExactVersion,
    target: NativeTarget,
    release_manifest_ref: ReleaseManifestIdentity,
    release_manifest_path: AbsolutePath,
    archive_digest: Digest,
    executable_digest: Digest,
    executable_path: AbsolutePath,
    install_root: AbsolutePath,
    verified_at: Timestamp,
}

impl InstallCatalog {
    pub fn open(
        state: Arc<ManagedDirectory>,
        write: bool,
        create: bool,
        ctx: &PlatformContext,
    ) -> Result<Self, Error> {
        let owner = state.observe_owner(ctx)?;
        let host = match owner.directory {
            #[cfg(unix)]
            NativeObjectKey::Posix {
                device,
                inode,
                birthtime_ns: Some(birthtime),
            } => migra_contracts::initialization_journal::local_host_id(
                owner.effective_uid,
                device,
                inode,
                birthtime,
            ),
            #[cfg(windows)]
            NativeObjectKey::Windows {
                volume_serial,
                file_id,
            } => migra_contracts::initialization_journal::windows_local_host_id(
                &owner.owner_sid,
                volume_serial,
                file_id,
                owner.creation_time,
            ),
            _ => return Err(Error::Unavailable),
        };
        let host = host.map_err(|_| Error::Integrity)?;
        let profile =
            BuiltinCatalogProfile::new(state.profile_id()).map_err(|_| Error::Unavailable)?;
        let operation = local_runtime_creation(&host.0).map_err(|_| Error::Integrity)?;
        let operation = typed(&operation)?;
        let locator = OpaqueId("local-state".into());
        let engine = SqliteCatalog::from_shared_roots([(locator.clone(), state.clone())])?;
        let request = || CatalogOpenRequest {
            location: CatalogLocation {
                root_locator: locator.clone(),
                relative_name: "runtime.sqlite".into(),
            },
            view: CatalogViewKind::Runtime {
                owner: host.clone(),
            },
            profile: profile.profile().clone(),
            ctx: call(operation.clone()),
        };
        let view = if write {
            engine.open_existing_read_write(request())
        } else {
            engine.open_existing_read_only(request())
        };
        let view = match view {
            Ok(view) => view,
            Err(error) if write && create && error.code == CatalogErrorCode::Missing => {
                match outcome(engine.create_new(CatalogCreateRequest {
                    open: request(),
                    operation_id: operation.clone(),
                    expected: Absent,
                })) {
                    Err(Error::Catalog(CatalogErrorCode::Conflict)) => {
                        engine.open_existing_read_write(request())?
                    }
                    result => result?,
                }
            }
            Err(error) if write && create && error.code == CatalogErrorCode::StorageUnavailable => {
                outcome(engine.resume_published_creation(request()))?
            }
            Err(error) => return Err(error.into()),
        };
        Ok(Self { state, host, view })
    }

    pub fn install(
        &mut self,
        root: &ManagedDirectory,
        root_path: &Path,
        verified: &VerifiedReleaseToken<ReadOnlyTypes>,
        ctx: &PlatformContext,
    ) -> Result<(InstallationRecord, bool), Error> {
        let summary = verified.summary();
        let root_name = absolute(root_path)?;
        let expected_name = installation_name(summary)?;
        let id = address(
            "installation",
            &serde_json::json!({"root": root_name, "directory": expected_name}),
        )?;
        let runtime = verified.runtime_identity(1).map_err(|_| Error::Integrity)?;
        self.retain_release_metadata(verified, ctx)?;
        let subject = ResourceSubject::RuntimeBytes {
            requirement: runtime.requirement().clone(),
        };
        let resource_key = CatalogKey::Resource {
            subject: subject.clone(),
        };
        let installation_key = CatalogKey::Installation { id: id.clone() };
        // All exact runtime publications share the same catalog row and a
        // cooperating writer barrier, even with a different installation root.
        let resource = retained_object_name(&subject).map_err(|_| Error::Integrity)?;
        let objects =
            self.state
                .open_private_child("objects", RootMode::CreatePrivateIfAbsent, ctx)?;
        let _guard = objects.acquire_resource_writer(&resource[7..], ctx)?;
        let operation = address("install", &id)?;
        let pending_pin = address("installation-pin", &operation)?;
        let mut reserved = self.one(&resource_key, &operation)?;
        if reserved.is_none() {
            let mut transaction = self.view.begin(None, call(typed(&operation)?))?;
            transaction.resource(ResourceCommand::BeginPublication {
                subject: subject.clone(),
                original_operation_id: operation.clone(),
                expected: ExpectedRevision::Absent {},
                closure_members: vec![ResourceSubject::Artifact {
                    artifact: summary.manifest_ref.clone(),
                }],
                publication_pin: Box::new(PinAcquireRequestBody {
                    operation_id: operation.clone(),
                    pin_id: pending_pin.clone(),
                    subject: subject.clone(),
                    owner: PinOwner::Publication {
                        operation_id: operation.clone(),
                    },
                    expected: ExpectedRevision::Absent {},
                    evidence_refs: vec![],
                }),
            })?;
            outcome(transaction.commit(typed(&operation)?, sha256(operation.0.as_bytes()), None))?;
            reserved = self.one(&resource_key, &operation)?;
        }
        let Some(CatalogRecord {
            body: CatalogBody::Resource { value },
            revision: resource_revision,
            ..
        }) = reserved
        else {
            return Err(Error::Integrity);
        };
        let confirm = match value.state {
            ResourceState::Reserved { operation_id } if operation_id == operation => true,
            ResourceState::Available {} => false,
            _ => return Err(Error::Conflict),
        };
        let materialized = materialize_native_release(NativeInstallRequest {
            root,
            verified,
            archive: context(ctx),
            stage: context(ctx),
        })?;
        if let Some(record) = self.one(&installation_key, &operation)? {
            let old = self.decode_installation(record, ctx)?;
            if old.install_root != root_name
                || old.executable_digest != summary.executable.digest
                || old.release_manifest_ref.digest != summary.manifest_ref.digest
            {
                return Err(Error::Integrity);
            }
            return Ok((old, true));
        }
        let directory = root_path.join(&materialized.directory_name);
        let record = Installed {
            installation_id: id,
            version: summary.version.clone(),
            target: summary.target,
            release_manifest_ref: runtime.version().release_manifest_ref.clone(),
            release_manifest_path: absolute(&directory.join("release.json"))?,
            archive_digest: summary.archive.digest.clone(),
            executable_digest: summary.executable.digest.clone(),
            executable_path: absolute(&directory.join(&materialized.executable_member))?,
            install_root: root_name,
            verified_at: summary.verified_at.clone(),
        };
        let receipt = self.retain("migra.local_installation", &record, ctx)?;
        let complete = address("complete-install", &operation)?;
        let finish = typed(&complete)?;
        let pin = if confirm {
            Some(
                self.one(
                    &CatalogKey::Pin {
                        id: pending_pin.clone(),
                    },
                    &operation,
                )?
                .ok_or(Error::Integrity)?,
            )
        } else {
            None
        };
        let mut tx = self.view.begin(None, call(finish.clone()))?;
        tx.check(CatalogReadCondition {
            key: resource_key,
            expected: ExpectedRevision::Exact {
                revision: resource_revision.clone(),
            },
        })?;
        if let Some(pin) = pin {
            tx.resource(ResourceCommand::ConfirmPublication {
                subject: subject.clone(),
                original_operation_id: operation,
                expected: resource_revision,
                materialization_evidence: vec![receipt.clone()],
            })?;
            tx.pin(PinCommand::Transition {
                request: PinTransitionRequestBody {
                    operation_id: complete.clone(),
                    pin_id: pending_pin,
                    expected: pin.revision,
                    next: migra_contracts::storage::PinState::Active {
                        binding_evidence: vec![receipt.clone()],
                    },
                    evidence_refs: vec![receipt.clone()],
                },
            })?;
        }
        tx.put(CatalogPut {
            key: installation_key.clone(),
            body: content(&receipt, vec![subject]),
            expected: ExpectedRevision::Absent {},
        })?;
        let commit = outcome(tx.commit(finish, receipt.digest.clone(), Some(receipt.clone())))?;
        let revision = commit
            .changed
            .into_iter()
            .find(|row| row.key == installation_key)
            .ok_or(Error::Integrity)?
            .revision;
        Ok((record.admit(receipt, revision), materialized.reused))
    }

    /// Retain exact runtime evidence for a package-managed CLI without creating
    /// an executable or default selection in the native installer's inventory.
    #[cfg(unix)]
    pub fn retain_packaged_runtime(
        &mut self,
        verified: &VerifiedReleaseToken<ReadOnlyTypes>,
        ctx: &PlatformContext,
    ) -> Result<(), Error> {
        let runtime = verified.runtime_identity(1).map_err(|_| Error::Integrity)?;
        let subject = ResourceSubject::RuntimeBytes {
            requirement: runtime.requirement().clone(),
        };
        crate::retain_verified_bundle(&self.state, verified, ctx)?;
        self.retain_release_metadata(verified, ctx)?;

        let name = retained_object_name(&subject).map_err(|_| Error::Integrity)?;
        let objects =
            self.state
                .open_private_child("objects", RootMode::CreatePrivateIfAbsent, ctx)?;
        let _guard = objects.acquire_resource_writer(&name[7..], ctx)?;
        let original = address("retain-packaged-runtime", runtime.requirement())?;
        let manifest = verified.summary().manifest_ref.clone();
        let (resource, pending_pin) = self.reserve_publication(
            &subject,
            &original,
            vec![ResourceSubject::Artifact {
                artifact: manifest.clone(),
            }],
        )?;
        if let Some(pin) = pending_pin {
            self.confirm_publication(
                subject,
                original,
                resource.revision,
                pin,
                manifest.clone(),
                manifest.digest,
            )?;
        }
        Ok(())
    }

    fn retain_release_metadata(
        &mut self,
        verified: &VerifiedReleaseToken<ReadOnlyTypes>,
        ctx: &PlatformContext,
    ) -> Result<(), Error> {
        let reference = &verified.summary().manifest_ref;
        let manifest = crate::release_selection::canonical_manifest(verified.manifest(), reference)
            .map_err(|_| Error::Integrity)?;
        self.retain_artifact(reference, &manifest, ctx)?;
        self.retain_release_schema(verified, ctx)
    }

    pub fn retain_installed_schema(
        &mut self,
        installed: &InstallationRecord,
        release: &ReleaseContext,
        native: &PlatformContext,
    ) -> Result<(), Error> {
        let verified = crate::verify_cached_release(
            &self.state,
            &installed.version,
            installed.target,
            release,
        )
        .map_err(|_| Error::Unavailable)?;
        let summary = verified.summary();
        if summary.manifest_ref.digest != installed.release_manifest_ref.digest
            || summary.executable.digest != installed.executable_digest
        {
            return Err(Error::Integrity);
        }
        self.retain_release_schema(&verified, native)
    }

    fn retain_release_schema(
        &mut self,
        verified: &VerifiedReleaseToken<ReadOnlyTypes>,
        native: &PlatformContext,
    ) -> Result<(), Error> {
        let reference = &verified.manifest().profiles.schema_bundle;
        if reference.kind != "migra.schemas" {
            return Ok(());
        }
        let blob = BlobRef {
            digest: reference.digest.clone(),
            byte_length: reference.byte_length.clone(),
        };
        let size = length(&blob.byte_length)?;
        if reference.format_revision != 1 || size == 0 || size > 16 * 1024 * 1024 {
            return Err(Error::Integrity);
        }
        if !verified
            .manifest()
            .shared_assets
            .iter()
            .any(|asset| asset.role == ReleaseAssetRole::Schema && asset.blob == blob)
        {
            return Err(Error::Integrity);
        }
        let snapshot = verified
            ._assets
            .iter()
            .find(|asset| asset.blob == blob)
            .ok_or(Error::Integrity)?;
        let reader = snapshot
            .snapshot
            .read
            .duplicate_reader(context(native), size)?;
        let mut bytes = Vec::with_capacity(size as usize);
        SnapshotReader {
            reader,
            offset: 0,
            size,
        }
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Integrity)?;
        if bytes.len() as u64 != size || sha256(&bytes) != reference.digest {
            return Err(Error::Integrity);
        }
        self.retain_artifact(reference, &bytes, native)
    }

    pub fn list(
        &self,
        state_path: &Path,
        root: &Path,
        ctx: &PlatformContext,
    ) -> Result<InstallationList, Error> {
        let operation = typed(&OpaqueId("list-installations".into()))?;
        let current = self.view.scan(CatalogScanRequest {
            namespace: CatalogNamespace::Installation,
            limit: 4096,
            cursor: None,
            ctx: call(operation.clone()),
        })?;
        if current.next_cursor.is_some() {
            return Err(Error::Unavailable);
        }
        let root = absolute(root)?;
        let mut installations = Vec::new();
        let mut retention = Vec::new();
        let pins = self.view.scan(CatalogScanRequest {
            namespace: CatalogNamespace::Pin,
            limit: 4096,
            cursor: None,
            ctx: call(operation.clone()),
        })?;
        if pins.next_cursor.is_some() || pins.generation != current.generation {
            return Err(Error::Conflict);
        }
        for row in current.records {
            let CatalogBody::Content { references, .. } = &row.body else {
                return Err(Error::Integrity);
            };
            let Some(subject @ ResourceSubject::RuntimeBytes { .. }) = references.first() else {
                return Err(Error::Integrity);
            };
            let subject = subject.clone();
            let installed = self.decode_installation(row, ctx)?;
            if installed.install_root == root {
                let mut pinned = false;
                let mut bindings = Vec::new();
                for pin in &pins.records {
                    let CatalogBody::Pin { value } = &pin.body else {
                        return Err(Error::Integrity);
                    };
                    if value.subject != subject {
                        continue;
                    }
                    let state = match value.state {
                        migra_contracts::storage::PinState::Pending { .. } => {
                            migra_contracts::release::PinState::Pending
                        }
                        migra_contracts::storage::PinState::Active { .. } => {
                            migra_contracts::release::PinState::Active
                        }
                        migra_contracts::storage::PinState::Held { .. } => {
                            migra_contracts::release::PinState::Held
                        }
                        migra_contracts::storage::PinState::Released { .. } => {
                            migra_contracts::release::PinState::Released
                        }
                    };
                    pinned |= state != migra_contracts::release::PinState::Released;
                    let owner = match value.owner {
                        PinOwner::ProjectLock { .. } => PinOwnerKind::ProjectLock,
                        PinOwner::Run { .. } => PinOwnerKind::Run,
                        PinOwner::Worker { .. } => PinOwnerKind::Worker,
                        PinOwner::Support { .. } => PinOwnerKind::Support,
                        PinOwner::Recovery { .. } => PinOwnerKind::Recovery,
                        PinOwner::UserHold { .. } => PinOwnerKind::UserHold,
                        PinOwner::Selection { .. } => PinOwnerKind::Selection,
                        PinOwner::Publication { .. }
                        | PinOwner::Draft { .. }
                        | PinOwner::CompileAttempt { .. } => continue,
                    };
                    bindings.push(PinSummary {
                        id: value.id.clone(),
                        state,
                        owner_kind: owner,
                        revision: value.revision.clone(),
                    });
                }
                retention.push(RetentionView {
                    installation_id: installed.installation_id.clone(),
                    pins: bindings,
                    gc_state: if pinned {
                        GcState::Pinned
                    } else {
                        GcState::Unknown
                    },
                });
                installations.push(installed);
            }
        }
        let selection = self
            .view
            .read(CatalogReadRequest {
                keys: vec![selection_key()],
                at_generation: Some(current.generation.clone()),
                ctx: call(operation),
            })?
            .records
            .pop()
            .map(|row| self.decode_selection(row, ctx))
            .transpose()?;
        Ok(InstallationList {
            installations,
            selection: selection.map_or(
                migra_contracts::Nullable::Null,
                migra_contracts::Nullable::Value,
            ),
            retention,
            observed_at: Timestamp(jiff::Timestamp::now().to_string()),
            catalog_revision: current.generation,
            scope: CatalogScope {
                catalog_id: address("runtime-catalog", &self.host)?,
                host_id: self.host.clone(),
                root: absolute(state_path)?,
                unknown_external_roots: true,
            },
        })
    }

    pub fn runtime_available(
        &self,
        requirement: &RuntimeRequirement,
        operation: &OpaqueId,
    ) -> Result<bool, Error> {
        let subject = ResourceSubject::RuntimeBytes {
            requirement: requirement.clone(),
        };
        let key = CatalogKey::Resource {
            subject: subject.clone(),
        };
        Ok(self.one(&key, operation)?.is_some_and(|row| {
            matches!(row.body, CatalogBody::Resource { value }
                if value.subject == subject && matches!(value.state, ResourceState::Available {}))
        }))
    }

    fn one(&self, key: &CatalogKey, operation: &OpaqueId) -> Result<Option<CatalogRecord>, Error> {
        Ok(self
            .view
            .read(CatalogReadRequest {
                keys: vec![key.clone()],
                at_generation: None,
                ctx: call(typed(operation)?),
            })?
            .records
            .pop())
    }

    fn decode_installation(
        &self,
        row: CatalogRecord,
        ctx: &PlatformContext,
    ) -> Result<InstallationRecord, Error> {
        let CatalogKey::Installation { id } = row.key else {
            return Err(Error::Integrity);
        };
        let CatalogBody::Content { payload, .. } = row.body else {
            return Err(Error::Integrity);
        };
        let record: Installed = self.open_record("migra.local_installation", &payload, ctx)?;
        if record.installation_id != id {
            return Err(Error::Integrity);
        }
        Ok(record.admit(payload, row.revision))
    }

    fn decode_selection(
        &self,
        row: CatalogRecord,
        ctx: &PlatformContext,
    ) -> Result<SelectionRecord, Error> {
        let CatalogBody::Content { payload, .. } = row.body else {
            return Err(Error::Integrity);
        };
        let mut selection: SelectionRecord =
            self.open_record("migra.local_selection", &payload, ctx)?;
        selection.revision = row.revision;
        Ok(selection)
    }

    fn retain(
        &mut self,
        kind: &str,
        value: &impl Serialize,
        ctx: &PlatformContext,
    ) -> Result<ArtifactRef, Error> {
        let bytes = document(kind, value)?;
        let reference = ArtifactRef {
            kind: kind.into(),
            format_revision: 1,
            digest: bytes.digest,
            byte_length: UInt64Decimal(bytes.bytes.len().to_string()),
        };
        self.retain_artifact(&reference, &bytes.bytes, ctx)?;
        Ok(reference)
    }

    fn retain_artifact(
        &mut self,
        reference: &ArtifactRef,
        bytes: &[u8],
        ctx: &PlatformContext,
    ) -> Result<(), Error> {
        let subject = ResourceSubject::Artifact {
            artifact: reference.clone(),
        };
        let name = retained_object_name(&subject).map_err(|_| Error::Integrity)?;
        let root =
            self.state
                .open_private_child("objects", RootMode::CreatePrivateIfAbsent, ctx)?;
        let _guard = root.acquire_resource_writer(&name[7..], ctx)?;
        let original = address("installer-receipt", reference)?;
        let (resource, pending_pin) = self.reserve_publication(&subject, &original, vec![])?;
        let marker = MaterializationMarker {
            kind: MaterializationMarkerKind::MaterializationMarker,
            format_version: 1,
            subject: subject.clone(),
            materialization_generation: resource.materialization_generation,
            content: BlobRef {
                digest: sha256(bytes),
                byte_length: reference.byte_length.clone(),
            },
            fs_profile: OpaqueId(root.profile_id().into()),
        };
        let marker_bytes = canonical_json(
            MATERIALIZATION_MARKER_DOMAIN,
            &serde_json::to_value(&marker).map_err(|_| Error::Integrity)?,
        )
        .map_err(|_| Error::Integrity)?;
        let proof = ArtifactRef {
            kind: "migra.materialization_marker".into(),
            format_revision: 1,
            digest: marker_bytes.digest,
            byte_length: UInt64Decimal(marker_bytes.bytes.len().to_string()),
        };
        match root.open_private_child(&name, RootMode::ExistingReadOnly, ctx) {
            Ok(record) => {
                for (filename, data) in [("payload", bytes), ("marker.json", &marker_bytes.bytes)] {
                    let input = record.read_file(ReadOpen {
                        relative: relative(filename),
                        expected_identity: None,
                        max_bytes: data.len() as u64,
                        ctx: context(ctx),
                    })?;
                    if digest(input.digest()?) != sha256(data) {
                        return Err(Error::Integrity);
                    }
                }
                confirm_durable(root.sync_metadata(ctx)?, &original, &name)?;
            }
            Err(cause) if cause.code == PlatformErrorCode::Missing => {
                if pending_pin.is_none() {
                    return Err(Error::Integrity);
                }
                let mut stage = root.stage_directory(context(ctx))?;
                for (filename, data) in [("payload", bytes), ("marker.json", &marker_bytes.bytes)] {
                    stage_member(&mut stage, &mut BTreeSet::new(), filename, false)?;
                    if stage.append(&relative(filename), 0, data)? != data.len() as u64 {
                        return Err(Error::Integrity);
                    }
                }
                confirm_durable(stage.sync()?, &original, &name)?;
                match root.publish_directory(stage, relative(&name)) {
                    FsMutation::Applied { durability, .. } => {
                        confirm_durable(durability, &original, &name)?
                    }
                    FsMutation::Rejected { error } => return Err(error.into()),
                    _ => {
                        return Err(Error::Unknown {
                            operation_id: original,
                            reconcile_key: name,
                        });
                    }
                }
            }
            Err(cause) => return Err(cause.into()),
        }
        if let Some(pin) = pending_pin {
            self.confirm_publication(
                subject,
                original,
                resource.revision,
                pin,
                proof,
                reference.digest.clone(),
            )?;
        }
        Ok(())
    }

    fn confirm_publication(
        &mut self,
        subject: ResourceSubject,
        original: OpaqueId,
        revision: Revision,
        pin: PinRecord,
        proof: ArtifactRef,
        digest: Digest,
    ) -> Result<(), Error> {
        let complete = address("confirm-installer-receipt", &original)?;
        let operation = typed(&complete)?;
        let mut tx = self.view.begin(None, call(operation.clone()))?;
        tx.resource(ResourceCommand::ConfirmPublication {
            subject,
            original_operation_id: original,
            expected: revision,
            materialization_evidence: vec![proof.clone()],
        })?;
        tx.pin(PinCommand::Transition {
            request: PinTransitionRequestBody {
                operation_id: complete,
                pin_id: pin.id,
                expected: pin.revision,
                next: migra_contracts::storage::PinState::Active {
                    binding_evidence: vec![proof.clone()],
                },
                evidence_refs: vec![proof.clone()],
            },
        })?;
        outcome(tx.commit(operation, digest, Some(proof)))?;
        Ok(())
    }

    fn reserve_publication(
        &mut self,
        subject: &ResourceSubject,
        original: &OpaqueId,
        closure_members: Vec<ResourceSubject>,
    ) -> Result<(ResourceRecord, Option<PinRecord>), Error> {
        let key = CatalogKey::Resource {
            subject: subject.clone(),
        };
        let pin_id = address("installer-receipt-pin", original)?;
        let mut row = self.one(&key, original)?;
        if row.is_none() {
            let operation = typed(original)?;
            let mut tx = self.view.begin(None, call(operation.clone()))?;
            tx.resource(ResourceCommand::BeginPublication {
                subject: subject.clone(),
                original_operation_id: original.clone(),
                expected: ExpectedRevision::Absent {},
                closure_members,
                publication_pin: Box::new(PinAcquireRequestBody {
                    operation_id: original.clone(),
                    pin_id: pin_id.clone(),
                    subject: subject.clone(),
                    owner: PinOwner::Publication {
                        operation_id: original.clone(),
                    },
                    expected: ExpectedRevision::Absent {},
                    evidence_refs: vec![],
                }),
            })?;
            outcome(tx.commit(operation, sha256(original.0.as_bytes()), None))?;
            row = self.one(&key, original)?;
        }
        let Some(CatalogRecord {
            body: CatalogBody::Resource { value },
            ..
        }) = row
        else {
            return Err(Error::Integrity);
        };
        let pin = match &value.state {
            ResourceState::Available {} => None,
            ResourceState::Reserved { operation_id } if operation_id == original => {
                let Some(CatalogRecord {
                    body: CatalogBody::Pin { value },
                    ..
                }) = self.one(&CatalogKey::Pin { id: pin_id }, original)?
                else {
                    return Err(Error::Integrity);
                };
                Some(value)
            }
            _ => return Err(Error::Conflict),
        };
        Ok((value, pin))
    }

    fn open_record<T: DeserializeOwned + Serialize>(
        &self,
        kind: &str,
        reference: &ArtifactRef,
        ctx: &PlatformContext,
    ) -> Result<T, Error> {
        if reference.kind != kind || reference.format_revision != 1 {
            return Err(Error::Integrity);
        }
        let name = retained_object_name(&ResourceSubject::Artifact {
            artifact: reference.clone(),
        })
        .map_err(|_| Error::Integrity)?;
        let size = reference
            .byte_length
            .0
            .parse::<u64>()
            .map_err(|_| Error::Integrity)?;
        if size > 65_536 {
            return Err(Error::Integrity);
        }
        let objects = self
            .state
            .open_private_child("objects", RootMode::ExistingReadOnly, ctx)?;
        let directory = objects.open_private_child(&name, RootMode::ExistingReadOnly, ctx)?;
        let file = directory.read_file(ReadOpen {
            relative: relative("payload"),
            expected_identity: None,
            max_bytes: size,
            ctx: context(ctx),
        })?;
        let chunk = file.read_chunk(migra_platform::NativeReadRange {
            offset: 0,
            max_bytes: size,
        })?;
        if chunk.bytes.len() as u64 != size {
            return Err(Error::Integrity);
        }
        let value = serde_json::from_slice(&chunk.bytes).map_err(|_| Error::Integrity)?;
        let canonical = document(kind, &value)?;
        if canonical.digest != reference.digest || canonical.bytes != chunk.bytes {
            return Err(Error::Integrity);
        }
        Ok(value)
    }
}

impl Installed {
    fn admit(self, owner_receipt: ArtifactRef, revision: Revision) -> InstallationRecord {
        InstallationRecord {
            installation_id: self.installation_id,
            version: self.version,
            target: self.target,
            release_manifest_ref: self.release_manifest_ref,
            release_manifest_path: self.release_manifest_path,
            archive_digest: self.archive_digest,
            executable_digest: self.executable_digest,
            executable_path: self.executable_path,
            install_root: self.install_root,
            owner_receipt,
            verifier_profile: ProfileRef {
                id: OpaqueId("migra.bundle-sha256".into()),
                revision: 2,
                digest: sha256(b"migra.install_bundle/2: pinned SHA-256 and exact assets"),
            },
            verified_at: self.verified_at,
            revision,
        }
    }
}

fn content(reference: &ArtifactRef, references: Vec<ResourceSubject>) -> CatalogBody {
    CatalogBody::Content {
        schema: SchemaRef {
            id: reference.kind.clone(),
            revision: 1,
            digest: sha256(reference.kind.as_bytes()),
        },
        payload: reference.clone(),
        references,
    }
}

fn selection_key() -> CatalogKey {
    CatalogKey::Selection {
        name: OpaqueId("default".into()),
    }
}

fn absolute(path: &Path) -> Result<AbsolutePath, Error> {
    path.to_str()
        .filter(|_| path.is_absolute())
        .map(|path| AbsolutePath(path.into()))
        .ok_or(Error::Integrity)
}

fn document(
    kind: &str,
    value: &impl Serialize,
) -> Result<migra_contracts::commands::CanonicalDocument, Error> {
    canonical_json(
        &format!("{kind}/1/jcs-rfc8785-v1"),
        &serde_json::to_value(value).map_err(|_| Error::Integrity)?,
    )
    .map_err(|_| Error::Integrity)
}

fn address(kind: &str, value: &impl Serialize) -> Result<OpaqueId, Error> {
    Ok(OpaqueId(format!(
        "{kind}:{}",
        &document(kind, value)?.digest.0[7..]
    )))
}

fn typed(operation: &OpaqueId) -> Result<OperationId, Error> {
    raw_core::identity(operation).map_err(|_| Error::Integrity)
}

fn call(operation_id: OperationId) -> CatalogContext {
    CatalogContext {
        operation_id,
        deadline: None,
        budget: CatalogBudget {
            limits: [
                ("catalog.records".into(), 8192),
                ("catalog.bytes".into(), 16 * 1024 * 1024),
                ("catalog.operations".into(), 16_384),
            ]
            .into(),
        },
    }
}

fn outcome<T>(value: CatalogCommitOutcome<T>) -> Result<T, Error> {
    match value {
        CatalogCommitOutcome::Committed { value, .. }
        | CatalogCommitOutcome::Unchanged { value, .. } => Ok(value),
        CatalogCommitOutcome::Rejected { error } => Err(error.into()),
        CatalogCommitOutcome::Unknown {
            operation_id,
            reconcile_key,
        } => Err(Error::Unknown {
            operation_id,
            reconcile_key,
        }),
    }
}

fn confirm_durable(value: NativeDurability, operation: &OpaqueId, name: &str) -> Result<(), Error> {
    match value {
        NativeDurability::Confirmed { .. } => Ok(()),
        _ => Err(Error::Unknown {
            operation_id: operation.clone(),
            reconcile_key: name.into(),
        }),
    }
}
