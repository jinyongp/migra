//! Owner-only file input into caller-owned protected storage. No plaintext
//! chunk allocation, path fallback, ownership repair or file mutation.
use super::*;

pub struct PrivateFileObservation {
    pub identity: NativeObjectKey,
    pub byte_length: u64,
    pub owner_uid: u32,
    pub mode: u32,
}
pub struct PrivateFileRead {
    reader: OpenFile,
    position: u64,
    length: u64,
}
/// Opaque native identity and metadata for the exact private file read. Its
/// representation contains no credential bytes or content digest.
#[derive(Eq, PartialEq)]
pub struct PrivateFileVersion {
    identity: NativeObjectKey,
    change: Change,
    owner_uid: u32,
    mode: u32,
}
fn private(owner: u32, current: u32, mode: u32, single_link: bool) -> bool {
    owner == current && single_link && matches!(mode & 0o7777, 0o400 | 0o600)
}
impl Directory {
    pub fn private_input(
        &self,
        request: ReadOpen<Identity>,
    ) -> Result<PrivateFileRead, PlatformError> {
        catalog::source_root_current(self, &request.ctx)?;
        let reader = self.read(request)?;
        let stat = reader
            .file
            .metadata()
            .map_err(|e| io_error(&reader.ctx, e, PlatformPhase::Opened, false))?;
        if !private(
            stat.uid(),
            rustix::process::geteuid().as_raw(),
            stat.mode(),
            stat.nlink() == 1,
        ) {
            return Err(error(
                &reader.ctx,
                PlatformErrorCode::PermissionDenied,
                PlatformPhase::Opened,
                false,
            ));
        }
        #[cfg(target_os = "macos")]
        super::apple::private_acl(&reader.file, &reader.ctx)?;
        let length = reader.initial.length;
        Ok(PrivateFileRead {
            reader,
            position: 0,
            length,
        })
    }
}
impl PrivateFileRead {
    pub fn byte_length(&self) -> u64 {
        self.length
    }
    /// The caller allocates/protects this buffer before entry. Reads remain
    /// sequential and bounded even when native reads return short chunks.
    pub fn read_into(&mut self, buffer: &mut [u8]) -> Result<usize, PlatformError> {
        let ctx = &self.reader.ctx;
        live(ctx, PlatformPhase::Opened)?;
        if buffer.is_empty() {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        if self.position == self.length {
            return Ok(0);
        }
        let remaining = ctx
            .max_read_bytes
            .saturating_sub(self.reader.consumed.get());
        let maximum = (buffer.len() as u64)
            .min(self.length - self.position)
            .min(remaining)
            .min(65536) as usize;
        if maximum == 0 {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        let mut length = None;
        for _ in 0..32 {
            live(ctx, PlatformPhase::Opened)?;
            match self
                .reader
                .file
                .read_at(&mut buffer[..maximum], self.position)
            {
                Ok(n) => {
                    length = Some(n);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_error(ctx, e, PlatformPhase::Opened, false)),
            }
        }
        let length = length
            .ok_or_else(|| error(ctx, PlatformErrorCode::Busy, PlatformPhase::Opened, false))?;
        if length == 0 {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        self.reader
            .consumed
            .set(self.reader.consumed.get() + length as u64);
        self.position += length as u64;
        Ok(length)
    }
    pub fn finish(self) -> Result<PrivateFileObservation, PlatformError> {
        self.finish_with_version()
            .map(|(observation, _)| observation)
    }

    pub fn finish_with_version(
        self,
    ) -> Result<(PrivateFileObservation, PrivateFileVersion), PlatformError> {
        let ctx = &self.reader.ctx;
        if self.position != self.length {
            return Err(error(
                ctx,
                PlatformErrorCode::Corrupt,
                PlatformPhase::Opened,
                false,
            ));
        }
        self.reader.sync_snapshot()?;
        let version = self.version()?;
        let identity = self.reader.observe()?.identity.key;
        Ok((
            PrivateFileObservation {
                identity,
                byte_length: self.length,
                owner_uid: version.owner_uid,
                mode: version.mode,
            },
            version,
        ))
    }

    /// Recheck the exact private file version without reading secret contents.
    pub fn verify_version(self, expected: &PrivateFileVersion) -> Result<(), PlatformError> {
        if &self.version()? != expected {
            return Err(error(
                &self.reader.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(())
    }

    fn version(&self) -> Result<PrivateFileVersion, PlatformError> {
        let ctx = &self.reader.ctx;
        let stat = self
            .reader
            .file
            .metadata()
            .map_err(|e| io_error(ctx, e, PlatformPhase::Opened, false))?;
        if !private(
            stat.uid(),
            rustix::process::geteuid().as_raw(),
            stat.mode(),
            stat.nlink() == 1,
        ) {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let observation = self.reader.observe()?;
        if observation.change != self.reader.initial {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        #[cfg(target_os = "macos")]
        super::apple::private_acl(&self.reader.file, ctx)?;
        Ok(PrivateFileVersion {
            identity: observation.identity.key,
            change: observation.change,
            owner_uid: stat.uid(),
            mode: stat.mode() & 0o7777,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_file_policy_rejects_other_owners_links_permissions_and_executable_bits() {
        assert!(private(1000, 1000, 0o100600, true));
        assert!(private(1000, 1000, 0o100400, true));
        for mode in [0o644, 0o640, 0o604, 0o700, 0o4600, 0o1600, 0] {
            assert!(!private(1000, 1000, mode, true));
        }
        assert!(!private(1001, 1000, 0o600, true));
        assert!(!private(1000, 1000, 0o600, false));
    }
}
