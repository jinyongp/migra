//! Exact Windows private-input identity. File contents and credential digests
//! stay outside these observations.
pub use super::PrivateFileRead;
use super::*;

pub struct PrivateFileObservation {
    pub identity: NativeObjectKey,
    pub byte_length: u64,
    pub owner_sid: Vec<u8>,
}

#[derive(PartialEq, Eq)]
pub struct PrivateFileVersion {
    change: Change,
    owner_sid: Vec<u8>,
}

impl PrivateFileRead {
    pub fn finish_with_version(
        self,
    ) -> Result<(PrivateFileObservation, PrivateFileVersion), PlatformError> {
        if self.offset != self.byte_length() {
            return Err(failure(
                &self.file.ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::Corrupt,
            ));
        }
        let version = self.version()?;
        let observation = PrivateFileObservation {
            identity: version.change.identity.clone(),
            byte_length: version.change.length,
            owner_sid: version.owner_sid.clone(),
        };
        Ok((observation, version))
    }

    pub fn verify_version(self, expected: &PrivateFileVersion) -> Result<(), PlatformError> {
        if self.version()? != *expected {
            return Err(failure(
                &self.file.ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        Ok(())
    }

    fn version(&self) -> Result<PrivateFileVersion, PlatformError> {
        let owner_sid = private_owner(&self.file)?;
        if owner_sid != self.owner {
            return Err(failure(
                &self.file.ctx,
                PlatformPhase::Opened,
                PlatformErrorCode::IdentityChanged,
            ));
        }
        Ok(PrivateFileVersion {
            change: self.file.observe()?.change,
            owner_sid,
        })
    }
}
