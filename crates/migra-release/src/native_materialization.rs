//! Publish the exact SHA-256-verified member inventory beneath an owner-only installation root.
#[cfg(test)]
mod tests;
use crate::{ArchiveError, VerifiedReleaseToken, unpack_ustar};
use migra_contracts::{
    Digest, UInt64Decimal,
    codec::{canonical_json, sha256},
    release::{ArchiveMember, VerifiedReleaseSummary},
};
#[cfg(unix)]
use migra_platform::unix::{OpenFile, StagedDirectory, catalog::ManagedDirectory};
#[cfg(windows)]
use migra_platform::windows::{
    OpenFile,
    catalog::{ManagedDirectory, StagedDirectory},
};
use migra_platform::{
    FsMutation, NativeDurability, NativeReadRange, PlatformContext, PlatformError,
    PlatformErrorCode, ReadOpen, RelativePath, RootMode, StageEntry, StageKind,
    read_only::ReadOnlyTypes,
};
use std::{
    collections::BTreeSet,
    io::{self, Read},
};

const MANIFEST: &str = "release.json";

pub struct NativeInstallRequest<'a> {
    pub root: &'a ManagedDirectory,
    pub verified: &'a VerifiedReleaseToken<ReadOnlyTypes>,
    pub archive: PlatformContext,
    pub stage: PlatformContext,
}

pub struct NativeMaterialization {
    pub directory_name: String,
    pub executable_member: String,
    pub verification: VerifiedReleaseSummary,
    pub reused: bool,
}

#[derive(Debug)]
pub enum NativeMaterializationError {
    Native(PlatformErrorCode),
    Archive(ArchiveError),
    Integrity,
    TrustConflict,
    Budget,
    Unknown { directory_name: String },
}

impl From<PlatformError> for NativeMaterializationError {
    fn from(error: PlatformError) -> Self {
        Self::Native(error.code)
    }
}
impl From<ArchiveError> for NativeMaterializationError {
    fn from(error: ArchiveError) -> Self {
        Self::Archive(error)
    }
}

pub fn materialize_native_release(
    request: NativeInstallRequest<'_>,
) -> Result<NativeMaterialization, NativeMaterializationError> {
    use NativeMaterializationError as Error;
    let NativeInstallRequest {
        root,
        verified,
        archive,
        stage: stage_ctx,
    } = request;
    let summary = verified.summary();
    let platform = verified
        .manifest()
        .platforms
        .iter()
        .find(|platform| platform.target == summary.target)
        .ok_or(Error::Integrity)?;
    let manifest =
        crate::release_selection::canonical_manifest(verified.manifest(), &summary.manifest_ref)
            .map_err(|_| Error::Integrity)?;
    if platform.archive.blob != summary.archive
        || platform
            .members
            .iter()
            .any(|member| member.path.0 == MANIFEST || member.path.0.starts_with("release.json/"))
    {
        return Err(Error::Integrity);
    }
    let directory_name = installation_name(summary)?;
    let name = directory_name.as_str();
    let installations = root;
    let _writer = installations.acquire_resource_writer(name, &stage_ctx)?;
    let sound = |reused| NativeMaterialization {
        directory_name: name.into(),
        executable_member: platform.executable_member.0.clone(),
        verification: summary.clone(),
        reused,
    };
    match installations.open_private_child(name, RootMode::ExistingReadOnly, &stage_ctx) {
        Ok(directory) => {
            verify_existing(&directory, &platform.members, &manifest, &stage_ctx)?;
            if !matches!(
                installations.sync_metadata(&stage_ctx)?,
                NativeDurability::Confirmed { .. }
            ) {
                return Err(Error::Unknown {
                    directory_name: name.into(),
                });
            }
            return Ok(sound(true));
        }
        Err(error) if error.code == PlatformErrorCode::Missing => {}
        Err(error) => return Err(error.into()),
    }
    let payload = verified
        ._assets
        .iter()
        .find(|asset| asset.blob == summary.archive)
        .ok_or(Error::Integrity)?;
    let size = length(&summary.archive.byte_length)?;
    let reader = payload.snapshot.read.duplicate_reader(archive, size)?;
    let max_count = stage_ctx.max_entries.saturating_sub(1);
    let max_bytes = stage_ctx
        .max_write_bytes
        .checked_sub(manifest.len() as u64)
        .ok_or(Error::Budget)?;
    let mut stage = installations.stage_directory(context(&stage_ctx))?;
    let mut directories = BTreeSet::new();
    let mut stage_error = None;
    let unpacked = unpack_ustar(
        SnapshotReader {
            reader,
            offset: 0,
            size,
        },
        &summary.archive,
        &platform.members,
        max_count,
        max_bytes,
        |member, offset, bytes| {
            let relative = relative(&member.path.0);
            let mut write = || {
                if offset == 0 {
                    stage_member(
                        &mut stage,
                        &mut directories,
                        &member.path.0,
                        member.executable,
                    )?;
                }
                stage.append(&relative, offset, bytes)
            };
            match write() {
                Ok(written) if written == bytes.len() as u64 => Ok(()),
                Ok(_) => Err(ArchiveError::Stage),
                Err(error) => {
                    stage_error = Some(error);
                    Err(ArchiveError::Stage)
                }
            }
        },
    );
    if let Some(error) = stage_error {
        return Err(error.into());
    }
    unpacked?;
    let marker = relative(MANIFEST);
    stage.create_entry(StageEntry {
        relative: relative(MANIFEST),
        kind: StageKind::RegularFile,
        private_executable: false,
    })?;
    if stage.append(&marker, 0, &manifest)? != manifest.len() as u64 {
        return Err(Error::Integrity);
    }
    for member in &platform.members {
        let relative = relative(&member.path.0);
        if digest(stage.digest_registered(&relative)?) != member.blob.digest
            || stage.registered_length(&relative)? != length(&member.blob.byte_length)?
        {
            return Err(Error::Integrity);
        }
    }
    if digest(stage.digest_registered(&marker)?) != sha256(&manifest) {
        return Err(Error::Integrity);
    }
    if !matches!(stage.sync()?, NativeDurability::Confirmed { .. }) {
        return Err(Error::Unknown {
            directory_name: name.into(),
        });
    }
    match installations.publish_directory(stage, relative(name)) {
        FsMutation::Applied {
            durability: NativeDurability::Confirmed { .. },
            ..
        } => Ok(sound(false)),
        FsMutation::Rejected { error } => Err(error.into()),
        _ => Err(Error::Unknown {
            directory_name: name.into(),
        }),
    }
}

pub(crate) fn installation_name(
    summary: &VerifiedReleaseSummary,
) -> Result<String, NativeMaterializationError> {
    let identity = canonical_json("migra/native-installation/1/jcs-rfc8785-v1", &serde_json::json!({
        "manifest": summary.manifest_ref, "target": summary.target, "archive": summary.archive, "executable": summary.executable,
    })).map_err(|_| NativeMaterializationError::Integrity)?;
    Ok(identity.digest.0[7..].into())
}

pub(crate) fn stage_member(
    stage: &mut StagedDirectory,
    directories: &mut BTreeSet<String>,
    name: &str,
    executable: bool,
) -> Result<(), PlatformError> {
    for (end, _) in name.match_indices('/') {
        let prefix = &name[..end];
        if directories.insert(prefix.to_owned()) {
            stage.create_entry(StageEntry {
                relative: relative(prefix),
                kind: StageKind::Directory,
                private_executable: false,
            })?;
        }
    }
    stage.create_entry(StageEntry {
        relative: relative(name),
        kind: StageKind::RegularFile,
        private_executable: executable,
    })
}

pub(crate) struct SnapshotReader {
    pub(crate) reader: OpenFile,
    pub(crate) offset: u64,
    pub(crate) size: u64,
}
impl Read for SnapshotReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.offset == self.size || output.is_empty() {
            return Ok(0);
        }
        let chunk = self
            .reader
            .read_chunk(NativeReadRange {
                offset: self.offset,
                max_bytes: (output.len() as u64).min(self.size - self.offset),
            })
            .map_err(|_| {
                io::Error::other("The verified archive changed or exceeded its read budget.")
            })?;
        if chunk.offset != self.offset || chunk.bytes.is_empty() {
            return Err(io::Error::other("The verified archive is incomplete."));
        }
        let length = chunk.bytes.len();
        output[..length].copy_from_slice(&chunk.bytes);
        self.offset += length as u64;
        Ok(length)
    }
}

pub(crate) fn verify_existing(
    directory: &ManagedDirectory,
    members: &[ArchiveMember],
    manifest: &[u8],
    ctx: &PlatformContext,
) -> Result<(), NativeMaterializationError> {
    use NativeMaterializationError as Error;
    let mut remaining = ctx.max_read_bytes;
    for record in members
        .iter()
        .map(|member| {
            Ok::<_, Error>((
                member.path.0.as_str(),
                length(&member.blob.byte_length)?,
                member.blob.digest.clone(),
                member.executable,
            ))
        })
        .chain(std::iter::once(Ok((
            MANIFEST,
            manifest.len() as u64,
            sha256(manifest),
            false,
        ))))
    {
        let (name, bytes, expected, executable) = record?;
        remaining = remaining.checked_sub(bytes).ok_or(Error::Budget)?;
        let input = directory
            .read_file(ReadOpen {
                relative: relative(name),
                expected_identity: None,
                max_bytes: bytes,
                ctx: context(ctx),
            })
            .map_err(|cause| match cause.code {
                PlatformErrorCode::BudgetExceeded
                | PlatformErrorCode::IdentityChanged
                | PlatformErrorCode::Missing => Error::Integrity,
                _ => cause.into(),
            })?;
        input
            .require_private_mode(executable)
            .map_err(|_| Error::Integrity)?;
        if input.observe()?.byte_length != bytes || digest(input.digest()?) != expected {
            return Err(Error::Integrity);
        }
    }
    Ok(())
}

pub(crate) fn length(length: &UInt64Decimal) -> Result<u64, NativeMaterializationError> {
    length
        .0
        .parse::<u64>()
        .ok()
        .filter(|number| number.to_string() == length.0)
        .ok_or(NativeMaterializationError::Integrity)
}

pub(crate) fn relative(path: &str) -> RelativePath {
    RelativePath {
        segments: path
            .split('/')
            .map(crate::bundle_directory::native_segment)
            .collect(),
    }
}

pub(crate) fn context(original: &PlatformContext) -> PlatformContext {
    PlatformContext {
        operation_id: migra_platform::NativeOperationId(original.operation_id.0.clone()),
        deadline_monotonic_ns: original.deadline_monotonic_ns,
        max_entries: original.max_entries,
        max_read_bytes: original.max_read_bytes,
        max_write_bytes: original.max_write_bytes,
        max_processes: original.max_processes,
    }
}

pub(crate) fn digest(bytes: [u8; 32]) -> Digest {
    use std::fmt::Write as _;
    let mut value = String::from("sha256:");
    for byte in bytes {
        let _ = write!(value, "{byte:02x}");
    }
    Digest(value)
}
