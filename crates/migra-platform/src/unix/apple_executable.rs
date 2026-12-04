//! Bind the running Mach-O to the vnode backing this code's executable region.
//! A display path or replacement at the launch path is insufficient evidence.
use super::*;
use libproc::{
    net_info::VInfoStat,
    proc_pid::{PIDInfo, PidInfoFlavor, pidinfo},
};
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;

pub struct SealedExecutable {
    pub(super) stage: LaunchStage,
    image: File,
    change: Change,
    digest: Sha256Bytes,
    length: u64,
}

pub(super) struct LaunchStage {
    root: Directory,
    pub(super) retain: bool,
}

fn staging_context(ctx: &PlatformContext) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(ctx.operation_id.0.clone()),
        deadline_monotonic_ns: ctx.deadline_monotonic_ns,
        max_read_bytes: ctx.max_read_bytes,
        max_write_bytes: ctx.max_write_bytes,
        max_entries: ctx.max_entries,
        max_processes: ctx.max_processes,
    }
}

impl LaunchStage {
    fn create(ctx: &PlatformContext) -> Result<Self, PlatformError> {
        let mut random = [0; 16];
        crate::startup::random_bytes(&mut random, ctx)?;
        let token = u128::from_le_bytes(random);
        // Darwin's world-writable sticky temp directory permits creating our
        // own name, but other users cannot rename the resulting private root.
        let path = std::path::PathBuf::from(format!("/private/tmp/migra-{token:032x}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|cause| io_error(ctx, cause, PlatformPhase::Staged, false))?;
        let root = Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: path.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadWrite,
            ctx: staging_context(ctx),
        });
        match root {
            Ok(root) => {
                let stage = Self {
                    root,
                    retain: false,
                };
                catalog::root_current(&stage.root, ctx)?;
                Ok(stage)
            }
            Err(error) => {
                let _ = std::fs::remove_dir(path);
                Err(error)
            }
        }
    }

    fn new_file(&self, name: &str, ctx: &PlatformContext) -> Result<File, PlatformError> {
        let fd = fs::openat(
            &self.root.fd,
            name,
            OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDWR,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|cause| native_error(ctx, cause, PlatformPhase::Staged, false))?;
        super::apple::private_acl(&fd, ctx)?;
        Ok(fd.into())
    }

    pub(super) fn stdin(
        &self,
        bytes: &[u8],
        ctx: &PlatformContext,
    ) -> Result<OwnedFd, PlatformError> {
        live(ctx, PlatformPhase::Staged)?;
        if bytes.len() as u64 > ctx.max_write_bytes {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Staged,
                false,
            ));
        }
        let file = self.new_file("input", ctx)?;
        file.write_all_at(bytes, 0)
            .map_err(|cause| io_error(ctx, cause, PlatformPhase::Staged, false))?;
        let reader = fs::openat(
            &self.root.fd,
            "input",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|cause| native_error(ctx, cause, PlatformPhase::Staged, false))?;
        let named = fs::fstat(&reader)
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::Staged, false))?;
        let held = fs::fstat(&file)
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::Staged, false))?;
        if named.st_dev != held.st_dev || named.st_ino != held.st_ino || named.st_nlink != 1 {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        fs::unlinkat(&self.root.fd, "input", fs::AtFlags::empty())
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::Staged, false))?;
        Ok(reader)
    }
}

impl Drop for LaunchStage {
    fn drop(&mut self) {
        if self.retain {
            return;
        }
        for name in ["image", "input"] {
            let _ = fs::unlinkat(&self.root.fd, name, fs::AtFlags::empty());
        }
        let held = fs::fstat(&self.root.fd);
        let named = fs::statat(fs::CWD, &self.root.path, fs::AtFlags::SYMLINK_NOFOLLOW);
        if matches!((held, named), (Ok(held), Ok(named)) if held.st_dev == named.st_dev && held.st_ino == named.st_ino)
        {
            let _ = std::fs::remove_dir(&self.root.path);
        }
    }
}

impl SealedExecutable {
    pub fn sha256(&self) -> &Sha256Bytes {
        &self.digest
    }

    pub fn byte_length(&self) -> u64 {
        self.length
    }

    pub(super) fn launch_path(
        &self,
        ctx: &PlatformContext,
    ) -> Result<std::path::PathBuf, PlatformError> {
        catalog::root_current(&self.stage.root, ctx)?;
        let name = "image";
        let named = self.stage.root.read(ReadOpen {
            relative: RelativePath {
                segments: vec![NativePath::Unix {
                    bytes: name.as_bytes().to_vec(),
                }],
            },
            expected_identity: Some(observation(&self.image, ctx)?.identity),
            max_bytes: self.length,
            ctx: staging_context(ctx),
        })?;
        if named.initial != self.change || observation(&self.image, ctx)?.change != self.change {
            return Err(error(
                ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        Ok(self.stage.root.path.join(name))
    }
}

impl Directory {
    pub fn seal_executable(
        &self,
        request: ExecutableOpen,
    ) -> Result<SealedExecutable, PlatformError> {
        let ctx = request.ctx;
        live(&ctx, PlatformPhase::BeforeOpen)?;
        let length = request.expected_length;
        if length < 4 || length > ctx.max_read_bytes || length > ctx.max_write_bytes {
            return Err(error(
                &ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::BeforeOpen,
                false,
            ));
        }
        let source = self.read(ReadOpen {
            relative: request.relative,
            expected_identity: None,
            max_bytes: length,
            ctx: staging_context(&ctx),
        })?;
        if source.initial.length != length {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Opened,
                false,
            ));
        }
        let stage = LaunchStage::create(&ctx)?;
        let image = stage.new_file("image", &ctx)?;
        let mut hash = Sha256::new();
        let mut offset = 0;
        while offset < length {
            let chunk = source.read_chunk(NativeReadRange {
                offset,
                max_bytes: (length - offset).min(65536),
            })?;
            if chunk.offset != offset || chunk.bytes.is_empty() {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::IdentityChanged,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            if offset == 0 && !is_macho(&chunk.bytes) {
                return Err(error(
                    &ctx,
                    PlatformErrorCode::Unsupported,
                    PlatformPhase::Staged,
                    false,
                ));
            }
            image
                .write_all_at(&chunk.bytes, offset)
                .map_err(|cause| io_error(&ctx, cause, PlatformPhase::Staged, false))?;
            hash.update(&chunk.bytes);
            offset += chunk.bytes.len() as u64;
        }
        let digest: Sha256Bytes = hash.finalize().into();
        if digest != request.expected_sha256 {
            return Err(error(
                &ctx,
                PlatformErrorCode::Corrupt,
                PlatformPhase::Staged,
                false,
            ));
        }
        source.sync_snapshot()?;
        fs::fchmod(&image, Mode::RUSR | Mode::XUSR)
            .map_err(|cause| native_error(&ctx, cause, PlatformPhase::Staged, false))?;
        // Darwin rejects a Mach-O launch if a writable handle is still open.
        let readonly = fs::openat(
            &stage.root.fd,
            "image",
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|cause| native_error(&ctx, cause, PlatformPhase::Staged, false))?;
        let readonly: File = readonly.into();
        let observed = observation(&readonly, &ctx)?;
        if observed.identity.key != observation(&image, &ctx)?.identity.key
            || observed.change.links != 1
        {
            return Err(error(
                &ctx,
                PlatformErrorCode::IdentityChanged,
                PlatformPhase::Staged,
                false,
            ));
        }
        drop(image);
        Ok(SealedExecutable {
            stage,
            image: readonly,
            change: observed.change,
            digest,
            length,
        })
    }
}

fn is_macho(bytes: &[u8]) -> bool {
    matches!(
        bytes.get(..4),
        Some([0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe | 0xbf])
    )
}

pub struct RunningImage {
    sha256: Sha256Bytes,
}

impl RunningImage {
    pub fn observe(ctx: &PlatformContext) -> Result<Self, PlatformError> {
        running_image_digest(ctx).map(|sha256| Self { sha256 })
    }

    pub fn sha256(&self) -> &Sha256Bytes {
        &self.sha256
    }
}

// proc_regionwithpathinfo in Darwin <sys/proc_info.h>. The skipped fields are
// fixed integer metadata (including vnode kind, padding and filesystem ID).
// This is plain initialized data for libproc's typed proc_pidinfo wrapper.
#[repr(C)]
struct RegionWithPath {
    protection: u32,
    region_fields: [u32; 19],
    address: u64,
    length: u64,
    stat: VInfoStat,
    vnode_fields: [u32; 4],
    path: [u8; 1024],
}

const _: () = assert!(std::mem::offset_of!(RegionWithPath, stat) == 96);
const _: () = assert!(std::mem::size_of::<RegionWithPath>() == 1272);

impl PIDInfo for RegionWithPath {
    fn flavor() -> PidInfoFlavor {
        PidInfoFlavor::RegionPathInfo
    }
}

#[inline(never)]
fn image_region(ctx: &PlatformContext) -> Result<RegionWithPath, PlatformError> {
    const VM_PROT_EXECUTE: u32 = 4;
    let address = image_region as *const () as u64;
    let unavailable = || {
        error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        )
    };
    let pid = i32::try_from(std::process::id()).map_err(|_| unavailable())?;
    let region: RegionWithPath = pidinfo(pid, address).map_err(|_| unavailable())?;
    if region.protection & VM_PROT_EXECUTE == 0
        || address
            .checked_sub(region.address)
            .is_none_or(|offset| offset >= region.length)
        || region.stat.vst_ino == 0
    {
        return Err(unavailable());
    }
    Ok(region)
}

impl RegionWithPath {
    fn matches(
        &self,
        metadata: &std::fs::Metadata,
        ctx: &PlatformContext,
    ) -> Result<bool, PlatformError> {
        let (device, inode, birth) = super::apple::identity(metadata, ctx)?;
        let vnode_birth = u64::try_from(self.stat.vst_birthtime)
            .ok()
            .and_then(|seconds| seconds.checked_mul(1_000_000_000))
            .and_then(|seconds| {
                seconds.checked_add(u64::try_from(self.stat.vst_birthtimensec).ok()?)
            });
        Ok(metadata.is_file()
            && device == u64::from(self.stat.vst_dev)
            && inode == self.stat.vst_ino
            && vnode_birth == Some(birth)
            && u64::try_from(self.stat.vst_size).ok() == Some(metadata.len())
            && (self.stat.vst_mtime, self.stat.vst_mtimensec)
                == (metadata.mtime(), metadata.mtime_nsec())
            && (self.stat.vst_ctime, self.stat.vst_ctimensec)
                == (metadata.ctime(), metadata.ctime_nsec()))
    }
}

pub fn running_image_digest(ctx: &PlatformContext) -> Result<Sha256Bytes, PlatformError> {
    let phase = PlatformPhase::Opened;
    live(ctx, PlatformPhase::BeforeOpen)?;
    let changed = || error(ctx, PlatformErrorCode::IdentityChanged, phase, false);
    let budget = || error(ctx, PlatformErrorCode::BudgetExceeded, phase, false);
    let io = |cause| io_error(ctx, cause, phase, false);
    let region = image_region(ctx)?;
    let end = region
        .path
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(changed)?;
    let path = std::path::Path::new(OsStr::from_bytes(&region.path[..end]));
    if !path.is_absolute() {
        return Err(changed());
    }
    let mut file = crate::input::open_explicit(path).map_err(io)?;
    let before = file.metadata().map_err(io)?;
    if !region.matches(&before, ctx)? {
        return Err(changed());
    }
    if before.len() == 0 || before.len() > ctx.max_read_bytes {
        return Err(budget());
    }
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    let mut total = 0u64;
    loop {
        live(ctx, phase)?;
        let read = match file.read(&mut buffer) {
            Err(cause) if cause.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result.map_err(io)?,
        };
        if read == 0 {
            break;
        }
        total = total.checked_add(read as u64).ok_or_else(budget)?;
        if total > ctx.max_read_bytes {
            return Err(budget());
        }
        digest.update(&buffer[..read]);
    }
    let after = file.metadata().map_err(io)?;
    if total != before.len()
        || !region.matches(&after, ctx)?
        || !image_region(ctx)?.matches(&after, ctx)?
    {
        return Err(changed());
    }
    live(ctx, phase)?;
    Ok(digest.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_image_uses_the_vnode_for_the_current_executable() {
        let path = std::env::current_exe().unwrap();
        let bytes = std::fs::read(path).unwrap();
        let ctx = PlatformContext {
            operation_id: NativeOperationId(b"apple-image-fixture".to_vec()),
            deadline_monotonic_ns: None,
            max_read_bytes: bytes.len() as u64,
            max_write_bytes: 0,
            max_entries: 0,
            max_processes: 0,
        };
        let expected: Sha256Bytes = Sha256::digest(bytes).into();
        assert!(matches!(RunningImage::observe(&ctx), Ok(image) if image.sha256() == &expected));
    }
}
