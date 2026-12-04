//! The default Windows entry keeps an exact selector image across version changes.
use super::*;
use crate::native_materialization::{SnapshotReader, length};
use migra_platform::{NativeOperationId, windows::ResourceGuard};
use std::io::Read;

pub(super) fn sha256_bytes(value: &Digest) -> Result<[u8; 32], Error> {
    let mut digest = [0u8; 32];
    let encoded = value.0.strip_prefix("sha256:").ok_or(Error::Integrity)?;
    if encoded.len() != 64 || !encoded.is_ascii() {
        return Err(Error::Integrity);
    }
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&encoded[index * 2..index * 2 + 2], 16)
            .map_err(|_| Error::Integrity)?;
    }
    Ok(digest)
}

pub(super) struct WindowsEntry<'a> {
    bin: ManagedDirectory,
    _guard: ResourceGuard,
    installation: &'a VerifiedInstallation,
    expected: &'a BlobRef,
    ctx: &'a PlatformContext,
}

impl<'a> WindowsEntry<'a> {
    pub(super) fn lock(
        bin: Directory,
        installation: &'a VerifiedInstallation,
        expected: &'a BlobRef,
        ctx: &'a PlatformContext,
    ) -> Result<Self, Error> {
        let bin = ManagedDirectory::admit(bin, ctx)?;
        let lock = sha256(b"migra windows default entry");
        let guard = bin.acquire_resource_writer(&lock.0[7..], ctx)?;
        Ok(Self {
            bin,
            _guard: guard,
            installation,
            expected,
            ctx,
        })
    }

    pub(super) fn matches(&self, expected_target: Option<&Path>) -> Result<bool, Error> {
        let expected_length = length(&self.expected.byte_length)?;
        let current = self.bin.read_file(ReadOpen {
            relative: relative(DEFAULT_ENTRY),
            expected_identity: None,
            max_bytes: expected_length,
            ctx: context(self.ctx),
        });
        match current {
            Ok(file) if expected_target.is_some() => {
                file.require_private_mode(true)?;
                Ok(file.observe()?.byte_length == expected_length
                    && digest(file.digest()?) == self.expected.digest)
            }
            Ok(_) => Ok(false),
            Err(error) if error.code == PlatformErrorCode::Missing => Ok(expected_target.is_none()),
            Err(error) if error.code == PlatformErrorCode::BudgetExceeded => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn publish(&self, _previous: Option<&Path>, target: &Path) -> Result<(), Error> {
        if self.matches(Some(target))? {
            return match self.bin.sync_metadata(self.ctx)? {
                NativeDurability::Confirmed { .. } => Ok(()),
                _ => Err(Error::Unavailable),
            };
        }
        if !self.matches(None)? || self.installation.selector.blob != *self.expected {
            return Err(Error::Conflict);
        }
        let length = length(&self.expected.byte_length)?;
        let expected = sha256_bytes(&self.expected.digest)?;
        let reader = self.installation.directory.read_file(ReadOpen {
            relative: relative(&self.installation.selector.path.0),
            expected_identity: None,
            max_bytes: length,
            ctx: context(self.ctx),
        })?;
        reader.require_private_mode(true)?;
        let mut reader = SnapshotReader {
            reader,
            offset: 0,
            size: length,
        };
        let mut nonce = [0u8; 16];
        migra_platform::startup::random_bytes(&mut nonce, self.ctx)?;
        let mut stage = self.bin.stage_file(PlatformContext {
            operation_id: NativeOperationId(nonce.into()),
            ..context(self.ctx)
        })?;
        let mut buffer = [0; 65536];
        let mut offset = 0;
        while offset < length {
            let count = reader.read(&mut buffer).map_err(|_| Error::Integrity)?;
            if count == 0 {
                return Err(Error::Integrity);
            }
            let end = stage.append(offset, &buffer[..count])?;
            if end != offset + count as u64 {
                return Err(Error::Integrity);
            }
            offset = end;
        }
        stage.sync_verified(&expected)?;
        match self.bin.publish_file(stage, relative(DEFAULT_ENTRY)) {
            FsMutation::Applied {
                durability: NativeDurability::Confirmed { .. },
                ..
            } => Ok(()),
            FsMutation::Rejected { error } => Err(error.into()),
            _ => Err(Error::Unavailable),
        }
    }
}
