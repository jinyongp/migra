//! Bind the running Mach-O to the vnode backing this code's executable region.
//! A display path or replacement at the launch path is insufficient evidence.
use super::*;
use libproc::{
    net_info::VInfoStat,
    proc_pid::{PIDInfo, PidInfoFlavor, pidinfo},
};
use std::io::Read;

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
