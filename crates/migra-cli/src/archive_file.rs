//! A bounded single-file archive of exact artifact and blob bytes.
use crate::{
    build_artifacts as objects, environment_outcome::Progress, initialization_command::Publications,
};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::{BlobReadRequest, ReadRange, StoreOperationObservation},
};
use migra_contracts::{
    self as w, ArtifactRef, BlobRef, UInt64Decimal,
    cli::{ExportBundle, ExportBundleAsset, ExportBundleKind, FormatRevisionOne},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
    release::{ProfileRef, RelativePath},
    storage::{
        ResourceState, ResourceSubject, RuntimeRequirement, StoreOperationResult, StoredClosure,
    },
};
use migra_core::{self as c, ErrorCode};
use migra_store::management::LocalManagementStore;
use std::collections::{BTreeMap, BTreeSet};

const MAGIC: &[u8] = b"MIGRA-ARCHIVE\x01\n";
pub(crate) const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 512;

#[derive(Default)]
struct Graph {
    artifacts: BTreeMap<c::ArtifactRef, (FrozenProtocolArtifact, BTreeSet<c::ArtifactRef>)>,
    blobs: BTreeMap<(c::Digest, u64), (BlobRef, Vec<u8>)>,
    runtimes: BTreeMap<(String, String, String), RuntimeRequirement>,
    /// Whether the archive holds the schemas of a release, as it did while
    /// they were small enough.
    schemas: bool,
}

/// Whether `artifact` holds a protected value, which never leaves its home.
pub(crate) fn protected<E: Fn(CodecFailure) -> CodecError>(
    protocol: &ProtocolCodec<'_, E>,
    artifact: &ArtifactRef,
    bytes: &[u8],
) -> Option<bool> {
    if artifact.kind != "migra.candidate" {
        return Some(false);
    }
    let decoded = protocol
        .verify_artifact(artifact, bytes, objects::limits())
        .ok()?;
    let ArtifactDocument::Candidate(candidate) = decoded.value else {
        return None;
    };
    Some(
        (candidate.assets.iter())
            .any(|asset| asset.sensitivity == w::domain::Sensitivity::Protected),
    )
}

pub(crate) struct Archive {
    pub manifest: ExportBundle,
    pub artifacts: Vec<FrozenProtocolArtifact>,
    pub blobs: Vec<(BlobRef, Vec<u8>)>,
}

impl Archive {
    pub(crate) fn admit_runtime(
        &self,
        stores: &LocalManagementStore,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<(), PortError> {
        let runtimes = self.manifest.closure.runtimes.iter().map(|requirement| {
            ResourceSubject::RuntimeBytes {
                requirement: requirement.clone(),
            }
        });
        let releases = self
            .manifest
            .closure
            .protected_dependencies
            .iter()
            .map(|artifact| ResourceSubject::Artifact {
                artifact: artifact.clone(),
            });
        for subject in runtimes.chain(releases) {
            if !stores
                .observe_resource(&subject, call)?
                .is_some_and(|entry| matches!(entry.state, ResourceState::Available {}))
            {
                return Err(publications.error(ErrorCode::NotFound, "artifact.required-runtime"));
            }
        }
        Ok(())
    }

    pub(crate) async fn restore<E: Fn(CodecFailure) -> CodecError>(
        &self,
        registry: &BuiltinRegistry<E>,
        stores: &LocalManagementStore,
        operation: &c::OperationId,
        call: &CallContext,
        publications: &Publications,
        progress: &mut Progress,
    ) -> Result<(Vec<ArtifactRef>, Vec<ArtifactRef>), PortError> {
        self.admit_runtime(stores, call, publications)?;
        for (blob, bytes) in &self.blobs {
            crate::documents::mutation::upload(
                stores,
                operation,
                blob,
                bytes,
                call,
                publications,
                progress,
            )
            .await?;
        }
        let mut recovered = Vec::new();
        let mut reused = Vec::new();
        for object in &self.artifacts {
            match objects::read(stores, object.artifact(), call, publications).await {
                Ok(bytes) if bytes == object.bytes() => {
                    let publication = objects::publication(stores, operation, object.artifact());
                    match stores
                        .artifacts
                        .resolve_operation(publication, call.clone())
                        .await?
                    {
                        StoreOperationObservation::NotRecorded => {
                            reused.push(object.artifact().clone());
                            continue;
                        }
                        StoreOperationObservation::Committed {
                            result: StoreOperationResult::ArtifactPublished { publication },
                            ..
                        } if &publication.artifact == object.artifact() => {
                            recovered.push(object.artifact().clone());
                            continue;
                        }
                        StoreOperationObservation::Rejected { error } => return Err(error),
                        // An interrupted import began this one.
                        StoreOperationObservation::Unknown { .. } => {}
                        _ => return Err(invalid(publications)),
                    }
                }
                Ok(_) => return Err(invalid(publications)),
                Err(error) if error.code == ErrorCode::NotFound => {}
                Err(error) => return Err(error),
            }
            objects::publish(
                stores,
                registry,
                operation,
                object,
                call,
                publications,
                progress,
            )
            .await?;
            recovered.push(object.artifact().clone());
        }
        Ok((recovered, reused))
    }
}

impl Graph {
    fn insert<E: Fn(CodecFailure) -> CodecError>(
        &mut self,
        protocol: &ProtocolCodec<'_, E>,
        artifact: &ArtifactRef,
        bytes: &[u8],
        publications: &Publications,
    ) -> Result<(Vec<ArtifactRef>, Vec<BlobRef>), PortError> {
        let failure = || invalid(publications);
        let object = protocol
            .freeze_artifact(artifact, bytes, objects::limits())
            .map_err(|_| failure())?;
        if protected(protocol, artifact, bytes).ok_or_else(failure)? {
            return Err(publications.error(ErrorCode::Denied, "artifact.protected-asset"));
        }
        let mut references = Vec::new();
        let mut blobs = Vec::new();
        for member in protocol
            .artifact_references(artifact, bytes, objects::limits())
            .map_err(|_| failure())?
        {
            match member {
                ResourceSubject::Artifact { artifact } => references.push(artifact),
                ResourceSubject::Blob { blob } => blobs.push(blob),
                ResourceSubject::RuntimeBytes { requirement } => {
                    let key = (
                        requirement.release_manifest.digest.0.clone(),
                        requirement.executable_digest.0.clone(),
                        requirement.native_target.clone(),
                    );
                    match self.runtimes.insert(key, requirement.clone()) {
                        Some(prior) if prior != requirement => return Err(failure()),
                        _ => {}
                    }
                }
                _ => return Err(failure()),
            }
        }
        // Runtime packages remain under the installation provider. The archive
        // preserves the exact requirement and release identity for admission.
        references.retain(|reference| {
            self.schemas && reference.kind == "migra.schemas"
                || !(ResourceSubject::Artifact {
                    artifact: reference.clone(),
                })
                .installed()
        });
        let dependencies = references
            .iter()
            .map(w::raw_core::artifact)
            .collect::<Result<_, _>>()
            .map_err(|_| failure())?;
        let identity = w::raw_core::artifact(artifact).map_err(|_| failure())?;
        self.artifacts.insert(identity, (object, dependencies));
        Ok((references, blobs))
    }

    fn files(&self) -> BTreeMap<String, &[u8]> {
        self.artifacts
            .values()
            .map(|(object, _)| {
                (
                    member_path("artifact", &object.artifact().digest),
                    object.bytes(),
                )
            })
            .chain(
                self.blobs
                    .values()
                    .map(|(blob, bytes)| (member_path("blob", &blob.digest), bytes.as_slice())),
            )
            .collect()
    }

    fn manifest(
        &self,
        root: &ArtifactRef,
        publications: &Publications,
    ) -> Result<ExportBundle, PortError> {
        let failure = || invalid(publications);
        let ids = self.artifacts.values().map(|(object, _)| object.artifact());
        let formats: BTreeMap<_, _> = self
            .artifacts
            .values()
            .map(|(object, _)| {
                let schema = object.schema();
                (
                    (schema.id.clone(), schema.revision),
                    ProfileRef {
                        id: w::OpaqueId(schema.id.clone()),
                        revision: schema.revision,
                        digest: schema.digest.clone(),
                    },
                )
            })
            .collect();
        let blobs = self
            .blobs
            .values()
            .map(|(reference, _)| reference.clone())
            .collect();
        let artifacts = ids
            .filter(|artifact| *artifact != root)
            .cloned()
            .collect::<Vec<_>>();
        let mut protected_dependencies = Vec::new();
        for runtime in self.runtimes.values() {
            let release = &runtime.release_manifest;
            if root != release
                && !artifacts.contains(release)
                && !protected_dependencies.contains(release)
            {
                protected_dependencies.push(release.clone());
            }
        }
        let closure = w::storage_codec::seal_stored_closure(StoredClosure {
            root: root.clone(),
            artifacts,
            blobs,
            runtimes: self.runtimes.values().cloned().collect(),
            protected_dependencies,
            digest: w::codec::sha256(b""),
        })
        .map_err(|_| failure())?;
        let files = self.files();
        if files.len() != self.artifacts.len() + self.blobs.len() {
            return Err(failure());
        }
        Ok(ExportBundle {
            kind: ExportBundleKind::ExportBundle,
            format_revision: FormatRevisionOne(1),
            root: root.clone(),
            closure,
            assets: files
                .into_iter()
                .map(|(path, bytes)| ExportBundleAsset {
                    blob: blob_ref(bytes),
                    path: RelativePath(path),
                })
                .collect(),
            required_readers: formats.into_values().collect(),
        })
    }
}

pub(crate) async fn capture<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    root: &ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<u8>, PortError> {
    let mut total = 0;
    let mut graph = Graph::default();
    let mut queue = vec![root.clone()];
    let protocol = ProtocolCodec::new(registry);
    while let Some(artifact) = queue.pop() {
        let key = w::raw_core::artifact(&artifact).map_err(|_| invalid(publications))?;
        if graph.artifacts.contains_key(&key) {
            continue;
        }
        account(&mut total, key.byte_length, publications)?;
        let bytes = objects::read(stores, &artifact, call, publications).await?;
        let (artifacts, blobs) = graph.insert(&protocol, &artifact, &bytes, publications)?;
        queue.extend(artifacts);
        for blob in blobs {
            let key = w::raw_core::blob(&blob).map_err(|_| invalid(publications))?;
            let identity = (key.digest.clone(), key.byte_length);
            if graph.blobs.contains_key(&identity) {
                continue;
            }
            account(&mut total, key.byte_length, publications)?;
            let bytes = read_blob(stores, key.clone(), call, publications).await?;
            if blob_ref(&bytes) != blob {
                return Err(invalid(publications));
            }
            graph.blobs.insert(identity, (blob, bytes));
        }
        if graph.artifacts.len() + graph.blobs.len() + queue.len() > MAX_MEMBERS {
            return Err(budget(publications));
        }
    }
    let manifest = graph.manifest(root, publications)?;
    let record = objects::freeze(
        registry,
        "migra.export_bundle",
        serde_json::to_value(&manifest).map_err(|_| invalid(publications))?,
        publications,
    )?;
    let mut bytes = Vec::new();
    bytes.extend(MAGIC);
    bytes.extend((record.bytes().len() as u32).to_be_bytes());
    bytes.extend(record.bytes());
    for member in graph.files().into_values() {
        bytes.extend(member);
    }
    if bytes.len() > MAX_BYTES {
        return Err(budget(publications));
    }
    Ok(bytes)
}

pub(crate) fn read<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    bytes: &[u8],
    publications: &Publications,
) -> Result<Archive, PortError> {
    let failure = || invalid(publications);
    if bytes.len() > MAX_BYTES {
        return Err(budget(publications));
    }
    let bytes = bytes.strip_prefix(MAGIC).ok_or_else(failure)?;
    let (header, bytes) = bytes.split_at_checked(4).ok_or_else(failure)?;
    let length = u32::from_be_bytes(header.try_into().map_err(|_| failure())?) as usize;
    let (manifest, mut data) = bytes.split_at_checked(length).ok_or_else(failure)?;
    let digest = w::codec::domain_digest("migra/export_bundle/1/jcs-rfc8785-v1", manifest)
        .map_err(|_| failure())?;
    let protocol = ProtocolCodec::new(registry);
    let decoded = protocol
        .verify_artifact(
            &ArtifactRef {
                kind: "migra.export_bundle".into(),
                format_revision: 1,
                digest,
                byte_length: UInt64Decimal(length.to_string()),
            },
            manifest,
            objects::limits(),
        )
        .map_err(|_| failure())?;
    let ArtifactDocument::ExportBundle(manifest) = decoded.value else {
        return Err(failure());
    };
    if manifest.assets.len() > MAX_MEMBERS {
        return Err(budget(publications));
    }
    let mut members = BTreeMap::new();
    for asset in &manifest.assets {
        let count = w::raw_core::blob(&asset.blob)
            .map_err(|_| failure())?
            .byte_length;
        if count > data.len() as u64 {
            return Err(failure());
        }
        let (bytes, rest) = data.split_at_checked(count as usize).ok_or_else(failure)?;
        if blob_ref(bytes) != asset.blob || members.insert(asset.path.0.as_str(), bytes).is_some() {
            return Err(failure());
        }
        data = rest;
    }
    if !data.is_empty() {
        return Err(failure());
    }
    let mut graph = Graph {
        schemas: (manifest.closure.artifacts.iter()).any(|member| member.kind == "migra.schemas"),
        ..Graph::default()
    };
    let mut queue = vec![manifest.root.clone()];
    while let Some(artifact) = queue.pop() {
        let key = w::raw_core::artifact(&artifact).map_err(|_| failure())?;
        if graph.artifacts.contains_key(&key) {
            continue;
        }
        let bytes = members
            .remove(member_path("artifact", &artifact.digest).as_str())
            .ok_or_else(failure)?;
        let (artifacts, blobs) = graph.insert(&protocol, &artifact, bytes, publications)?;
        queue.extend(artifacts);
        for blob in blobs {
            let key = w::raw_core::blob(&blob).map_err(|_| failure())?;
            let identity = (key.digest, key.byte_length);
            if graph.blobs.contains_key(&identity) {
                continue;
            }
            let bytes = members
                .remove(member_path("blob", &blob.digest).as_str())
                .ok_or_else(failure)?;
            if blob_ref(bytes) != blob {
                return Err(failure());
            }
            graph.blobs.insert(identity, (blob, bytes.to_vec()));
        }
        if graph.artifacts.len() + graph.blobs.len() + queue.len() > MAX_MEMBERS {
            return Err(budget(publications));
        }
    }
    if !members.is_empty() || graph.manifest(&manifest.root, publications)? != *manifest {
        return Err(failure());
    }
    let mut published = BTreeSet::new();
    let mut ordered = Vec::new();
    while !graph.artifacts.is_empty() {
        let next = graph
            .artifacts
            .iter()
            .find_map(|(reference, (_, dependencies))| {
                dependencies
                    .is_subset(&published)
                    .then(|| reference.clone())
            })
            .ok_or_else(failure)?;
        let (object, _) = graph.artifacts.remove(&next).ok_or_else(failure)?;
        published.insert(next);
        ordered.push(object);
    }
    Ok(Archive {
        manifest: *manifest,
        artifacts: ordered,
        blobs: graph.blobs.into_values().collect(),
    })
}

pub(crate) async fn read_blob(
    stores: &LocalManagementStore,
    blob: c::BlobRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<u8>, PortError> {
    let length = blob.byte_length;
    if length > MAX_BYTES as u64 {
        return Err(budget(publications));
    }
    let mut opened = stores
        .artifacts
        .open_blob(BlobReadRequest {
            blob,
            ctx: call.clone(),
        })
        .await?;
    let result = async {
        let mut bytes = Vec::with_capacity(length as usize);
        while (bytes.len() as u64) < length {
            let offset = bytes.len() as u64;
            let max_bytes = 65_536.min(length - offset);
            let chunk = opened.read(ReadRange { offset, max_bytes }).await?;
            if chunk.offset != offset
                || chunk.bytes.is_empty()
                || chunk.bytes.len() as u64 > max_bytes
                || chunk.end != (offset + chunk.bytes.len() as u64 == length)
            {
                return Err(invalid(publications));
            }
            bytes.extend(chunk.bytes);
        }
        Ok(bytes)
    }
    .await;
    match (result, opened.close().await) {
        (Ok(bytes), Ok(())) => Ok(bytes),
        (Err(mut error), Err(close)) => {
            error.diagnostics.extend(close.diagnostics);
            Err(error)
        }
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

fn member_path(kind: &str, digest: &w::Digest) -> String {
    format!("{kind}/{}", digest.0.trim_start_matches("sha256:"))
}

pub(crate) fn blob_ref(bytes: &[u8]) -> BlobRef {
    BlobRef {
        digest: w::codec::sha256(bytes),
        byte_length: UInt64Decimal(bytes.len().to_string()),
    }
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "artifact.archive-integrity")
}

fn budget(publications: &Publications) -> PortError {
    publications.error(ErrorCode::BudgetExceeded, "artifact.archive-budget")
}

fn account(bytes: &mut usize, length: u64, publications: &Publications) -> Result<(), PortError> {
    if length > MAX_BYTES as u64 || *bytes + length as usize > MAX_BYTES {
        return Err(budget(publications));
    }
    *bytes += length as usize;
    Ok(())
}
