use super::super::*;
use super::{failure, net};
use std::{os::unix::fs::FileTypeExt, path::PathBuf};

pub(super) struct Endpoint {
    root: Directory,
    name: String,
}

pub(super) struct BoundSocket {
    endpoint: Endpoint,
    device: u64,
    inode: u64,
}

impl Endpoint {
    pub(super) fn open(
        owner: &catalog::OwnerObservation,
        name: &[u8],
        create: bool,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        // Darwin limits sockaddr_un.sun_path to 104 bytes. Keep endpoints in
        // a private, fixed-length local directory rather than shortening the
        // caller's operation identity or depending on worktree path length.
        let root = Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: format!("/private/tmp/migra-ctl-{}", owner.effective_uid).into_bytes(),
            },
            mode: if create {
                RootMode::CreatePrivateIfAbsent
            } else {
                RootMode::ExistingReadOnly
            },
            ctx: PlatformContext {
                operation_id: NativeOperationId(ctx.operation_id.0.clone()),
                deadline_monotonic_ns: ctx.deadline_monotonic_ns,
                max_read_bytes: ctx.max_read_bytes,
                max_write_bytes: ctx.max_write_bytes,
                max_entries: ctx.max_entries,
                max_processes: 0,
            },
        })?;
        catalog::root_current(&root, ctx)?;
        catalog::local_profile(&root, ctx)?;
        let NativeObjectKey::Posix {
            device,
            inode,
            birthtime_ns: Some(birth),
        } = owner.directory
        else {
            return Err(failure(ctx, PlatformErrorCode::Unsupported));
        };
        let mut hash = Sha256::new();
        hash.update(b"migra/control/1/macos\0");
        hash.update(device.to_le_bytes());
        hash.update(inode.to_le_bytes());
        hash.update(birth.to_le_bytes());
        hash.update(name);
        let name = hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self { root, name })
    }

    pub(super) fn path(&self) -> PathBuf {
        self.root.path.join(&self.name)
    }

    pub(super) fn bound(self, ctx: &PlatformContext) -> Result<BoundSocket, PlatformError> {
        let meta = std::fs::symlink_metadata(self.path())
            .map_err(|cause| io_error(ctx, cause, PlatformPhase::Ipc, false))?;
        if !meta.file_type().is_socket() || meta.uid() != rustix::process::geteuid().as_raw() {
            return Err(failure(ctx, PlatformErrorCode::IdentityChanged));
        }
        Ok(BoundSocket {
            endpoint: self,
            device: meta.dev(),
            inode: meta.ino(),
        })
    }

    pub(super) fn connect_inputs(
        &self,
        ctx: &PlatformContext,
    ) -> Result<(OwnedFd, net::SocketAddrUnix), PlatformError> {
        let error = |cause| native_error(ctx, cause, PlatformPhase::Ipc, false);
        let address = net::SocketAddrUnix::new(self.path()).map_err(error)?;
        let stream =
            net::socket(net::AddressFamily::UNIX, net::SocketType::STREAM, None).map_err(error)?;
        rustix::io::fcntl_setfd(&stream, rustix::io::FdFlags::CLOEXEC).map_err(error)?;
        fs::fcntl_setfl(&stream, OFlags::NONBLOCK).map_err(error)?;
        Ok((stream, address))
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(self.endpoint.path()).is_ok_and(|meta| {
            meta.file_type().is_socket() && meta.dev() == self.device && meta.ino() == self.inode
        }) {
            let _ = fs::unlinkat(
                &self.endpoint.root.fd,
                self.endpoint.name.as_str(),
                fs::AtFlags::empty(),
            );
        }
    }
}
