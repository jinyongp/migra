//! macOS checks on the opened vnode. POSIX mode bits alone cannot establish
//! privacy on a filesystem that supports extended ACLs.

use super::*;
use std::{ffi::CString, os::fd::AsFd, path::Path};

pub(super) fn private_acl(fd: impl AsFd, ctx: &PlatformContext) -> Result<(), PlatformError> {
    let acl = calcifer_macos_acl::read_acl(fd.as_fd())
        .map_err(|cause| io_error(ctx, cause, PlatformPhase::Opened, false))?;
    if !acl.is_empty() {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    Ok(())
}

/// The same privacy rule for a file SQLite may have open in this process.
pub(super) fn private_acl_at(path: &Path, ctx: &PlatformContext) -> Result<(), PlatformError> {
    let entries = CString::new(path.as_os_str().as_bytes())
        .map_err(std::io::Error::from)
        .and_then(|path| migra_platform_sys::macos::has_acl_entries(&path))
        .map_err(|cause| io_error(ctx, cause, PlatformPhase::Opened, false))?;
    if entries {
        return Err(error(
            ctx,
            PlatformErrorCode::PermissionDenied,
            PlatformPhase::Opened,
            false,
        ));
    }
    Ok(())
}

pub(super) fn local_profile(
    root: &Directory,
    ctx: &PlatformContext,
) -> Result<&'static str, PlatformError> {
    // Darwin <sys/mount.h>. Ownership-ignored volumes cannot enforce a
    // private managed root even when they report a restrictive POSIX mode.
    const MNT_LOCAL: u32 = 0x0000_1000;
    const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;
    let stat = fs::fstatfs(&root.fd)
        .map_err(|cause| native_error(ctx, cause, PlatformPhase::Opened, false))?;
    let name = stat.f_fstypename.map(|byte| byte as u8);
    if stat.f_flags & (MNT_LOCAL | MNT_IGNORE_OWNERSHIP) != MNT_LOCAL
        || !name.starts_with(b"apfs\0")
    {
        return Err(error(
            ctx,
            PlatformErrorCode::Unsupported,
            PlatformPhase::Opened,
            false,
        ));
    }
    Ok("macos.apfs.local-v1")
}

pub(super) fn identity(
    metadata: &std::fs::Metadata,
    ctx: &PlatformContext,
) -> Result<(u64, u64, u64), PlatformError> {
    let birth = metadata
        .created()
        .ok()
        .and_then(|created| created.duration_since(UNIX_EPOCH).ok())
        .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
        .ok_or_else(|| {
            error(
                ctx,
                PlatformErrorCode::Unsupported,
                PlatformPhase::Opened,
                false,
            )
        })?;
    Ok((metadata.dev(), metadata.ino(), birth))
}

pub(super) fn root_metadata(
    root: &Directory,
    ctx: &PlatformContext,
) -> Result<std::fs::Metadata, PlatformError> {
    let file = File::from(
        rustix::io::fcntl_dupfd_cloexec(&root.fd, 3)
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::Opened, false))?,
    );
    file.metadata()
        .map_err(|cause| io_error(ctx, cause, PlatformPhase::Opened, false))
}
