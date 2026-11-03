//! Opened local source roots. Ordinary repository permissions are accepted;
//! these roots never claim managed-storage privacy or global snapshot atomicity.
use super::*;
use std::sync::Arc;

pub struct SourceDirectory {
    root: Arc<Directory>,
    identity: Sha256Bytes,
    device: u64,
    profile: &'static str,
}
pub struct SourceFile {
    root: Arc<Directory>,
    root_identity: Sha256Bytes,
    segments: Vec<Vec<u8>>,
    file: OpenFile,
}
pub struct SourceObservation {
    pub revision: Sha256Bytes,
    pub object_identity: Sha256Bytes,
    pub byte_length: u64,
}
fn field(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_le_bytes());
    hash.update(value);
}
fn root_identity(
    root: &Directory,
    ctx: &PlatformContext,
) -> Result<(Sha256Bytes, u64), PlatformError> {
    let stat = fs::statx(
        &root.fd,
        "",
        fs::AtFlags::EMPTY_PATH | fs::AtFlags::SYMLINK_NOFOLLOW,
        fs::StatxFlags::INO | fs::StatxFlags::BTIME,
    )
    .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
    if stat.stx_mask & fs::StatxFlags::BTIME.bits() == 0 {
        return Err(error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        ));
    }
    let device = fs::makedev(stat.stx_dev_major, stat.stx_dev_minor);
    let mut hash = Sha256::new();
    hash.update(b"migra/source-root-identity/1/linux\0");
    hash.update(device.to_le_bytes());
    hash.update(stat.stx_ino.to_le_bytes());
    hash.update(stat.stx_btime.tv_sec.to_le_bytes());
    hash.update(stat.stx_btime.tv_nsec.to_le_bytes());
    Ok((hash.finalize().into(), device))
}
impl SourceDirectory {
    pub fn admit(root: Directory, ctx: &PlatformContext) -> Result<Self, PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        catalog::source_root_current(&root, ctx)?;
        let profile = catalog::local_profile(&root, ctx)?;
        let (identity, device) = root_identity(&root, ctx)?;
        Ok(Self {
            root: Arc::new(root),
            identity,
            device,
            profile,
        })
    }
    pub fn profile_id(&self) -> &str {
        self.profile
    }
    pub fn read(
        &self,
        relative: RelativePath,
        max_bytes: u64,
        ctx: PlatformContext,
    ) -> Result<SourceFile, PlatformError> {
        catalog::source_root_current(&self.root, &ctx)?;
        if root_identity(&self.root, &ctx)?.0 != self.identity {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let segments = relative
            .segments
            .iter()
            .map(|segment| component(segment, &ctx).map(|name| name.as_bytes().to_vec()))
            .collect::<Result<Vec<_>, _>>()?;
        let file = self.root.read(ReadOpen {
            relative,
            expected_identity: None,
            max_bytes,
            ctx,
        })?;
        if !matches!(file.observe()?.identity.key,
            NativeObjectKey::Posix { device, birthtime_ns: Some(_), .. } if device == self.device)
        {
            return Err(error(
                &file.ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(SourceFile {
            root: self.root.clone(),
            root_identity: self.identity,
            segments,
            file,
        })
    }
}
impl SourceFile {
    fn current(&self) -> Result<(), PlatformError> {
        catalog::source_root_current(&self.root, &self.file.ctx)?;
        if root_identity(&self.root, &self.file.ctx)?.0 != self.root_identity {
            return Err(error(
                &self.file.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(())
    }
    pub fn byte_length(&self) -> u64 {
        self.file.initial.length
    }
    pub fn digest(&self) -> Result<Sha256Bytes, PlatformError> {
        self.current()?;
        let digest = self.file.digest()?;
        self.current()?;
        Ok(digest)
    }
    pub fn digest_domain(&self, domain: &[u8]) -> Result<Sha256Bytes, PlatformError> {
        self.current()?;
        let digest = self.file.digest_domain(domain)?;
        self.current()?;
        Ok(digest)
    }
    pub fn read_chunk(&self, range: NativeReadRange) -> Result<NativeChunk, PlatformError> {
        self.current()?;
        let chunk = self.file.read_chunk(range)?;
        self.current()?;
        Ok(chunk)
    }
    pub fn observe(
        &self,
        root_scope: &[u8],
        raw_digest: Sha256Bytes,
    ) -> Result<SourceObservation, PlatformError> {
        self.current()?;
        let observation = self.file.observe()?;
        if root_scope.is_empty() || observation.change != self.file.initial {
            return Err(error(
                &self.file.ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let NativeObjectKey::Posix {
            device,
            inode,
            birthtime_ns: Some(birth),
        } = observation.identity.key
        else {
            return Err(error(
                &self.file.ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            ));
        };
        let mut identity = Sha256::new();
        identity.update(b"migra/source-file-identity/1/linux\0");
        identity.update(device.to_le_bytes());
        identity.update(inode.to_le_bytes());
        identity.update(birth.to_le_bytes());
        let object_identity: Sha256Bytes = identity.finalize().into();
        let mut hash = Sha256::new();
        hash.update(b"migra/source-revision/1/linux\0");
        field(&mut hash, root_scope);
        hash.update(self.root_identity);
        hash.update(object_identity);
        hash.update((self.segments.len() as u64).to_le_bytes());
        for segment in &self.segments {
            field(&mut hash, segment);
        }
        hash.update(observation.change.length.to_le_bytes());
        for part in [
            observation.change.modified.0,
            observation.change.modified.1,
            observation.change.changed.0,
            observation.change.changed.1,
        ] {
            hash.update(part.to_le_bytes());
        }
        hash.update(raw_digest);
        self.current()?;
        Ok(SourceObservation {
            revision: hash.finalize().into(),
            object_identity,
            byte_length: observation.byte_length,
        })
    }
}
