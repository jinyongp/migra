//! Same-owner control channels with native peer credentials and bounded frames.
use super::{catalog::ManagedDirectory, error, io_error, live, monotonic_ns, native_error};
use crate::{
    PeerMechanism, PeerObservation, PlatformContext, PlatformError, PlatformErrorCode,
    PlatformPhase,
};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    net,
    process::geteuid,
};
#[cfg(target_os = "linux")]
use std::os::linux::net::SocketAddrExt;
use std::{
    io::{Read, Write},
    os::unix::net::{SocketAddr, UnixListener, UnixStream},
    time::Duration,
};

#[cfg(target_os = "macos")]
mod apple;

const PREFIX: &[u8] = b"migra.control.v1.";
const MAX_FRAME: u64 = 65_536;

pub struct ControlListener {
    listener: UnixListener,
    #[cfg(target_os = "macos")]
    _socket: apple::BoundSocket,
}

pub struct ControlChannel {
    stream: UnixStream,
    peer: (u32, u32),
    sent: bool,
    received: bool,
}

fn address(key: &str, ctx: &PlatformContext) -> Result<Vec<u8>, PlatformError> {
    if key.len() != 64
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(failure(ctx, PlatformErrorCode::InvalidPath));
    }
    Ok([PREFIX, key.as_bytes()].concat())
}

fn failure(ctx: &PlatformContext, code: PlatformErrorCode) -> PlatformError {
    error(ctx, code, PlatformPhase::Ipc, false)
}

impl ControlListener {
    pub fn bind(
        root: &ManagedDirectory,
        key: &str,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        live(ctx, PlatformPhase::Ipc)?;
        let owner = root.observe_owner(ctx)?;
        if !owner.writable_handle {
            return Err(failure(ctx, PlatformErrorCode::PermissionDenied));
        }
        let name = address(key, ctx)?;
        #[cfg(target_os = "linux")]
        let address = SocketAddr::from_abstract_name(name)
            .map_err(|cause| io_error(ctx, cause, PlatformPhase::Ipc, false))?;
        #[cfg(target_os = "macos")]
        let endpoint = apple::Endpoint::open(&owner, &name, true, ctx)?;
        #[cfg(target_os = "macos")]
        let address = SocketAddr::from_pathname(endpoint.path())
            .map_err(|cause| io_error(ctx, cause, PlatformPhase::Ipc, false))?;
        let listener = UnixListener::bind_addr(&address).map_err(|cause| {
            if cause.kind() == std::io::ErrorKind::AddrInUse {
                failure(ctx, PlatformErrorCode::AlreadyExists)
            } else {
                io_error(ctx, cause, PlatformPhase::Ipc, false)
            }
        })?;
        #[cfg(target_os = "macos")]
        let socket = endpoint.bound(ctx)?;
        listener
            .set_nonblocking(true)
            .map_err(|cause| io_error(ctx, cause, PlatformPhase::Ipc, false))?;
        Ok(Self {
            listener,
            #[cfg(target_os = "macos")]
            _socket: socket,
        })
    }

    pub fn accept(&self, ctx: &PlatformContext) -> Result<Option<ControlChannel>, PlatformError> {
        live(ctx, PlatformPhase::Ipc)?;
        match self.listener.accept() {
            Ok((stream, _)) => ControlChannel::authenticate(stream, ctx).map(Some),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(cause) => Err(io_error(ctx, cause, PlatformPhase::Ipc, false)),
        }
    }
}

impl ControlChannel {
    pub fn connect(
        root: &ManagedDirectory,
        key: &str,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        live(ctx, PlatformPhase::Ipc)?;
        let _owner = root.observe_owner(ctx)?;
        let name = address(key, ctx)?;
        #[cfg(target_os = "linux")]
        let addr = net::SocketAddrUnix::new_abstract_name(&name)
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::Ipc, false))?;
        #[cfg(target_os = "macos")]
        let endpoint = apple::Endpoint::open(&_owner, &name, false, ctx)?;
        #[cfg(target_os = "macos")]
        let (fd, addr) = endpoint.connect_inputs(ctx)?;
        #[cfg(target_os = "linux")]
        let fd = net::socket_with(
            net::AddressFamily::UNIX,
            net::SocketType::STREAM,
            net::SocketFlags::NONBLOCK | net::SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|cause| native_error(ctx, cause, PlatformPhase::Ipc, false))?;
        net::connect(&fd, &addr)
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::Ipc, false))?;
        Self::authenticate(UnixStream::from(fd), ctx)
    }

    fn authenticate(stream: UnixStream, ctx: &PlatformContext) -> Result<Self, PlatformError> {
        let peer = peer(&stream, ctx)?;
        if peer.0 != geteuid().as_raw() {
            return Err(failure(ctx, PlatformErrorCode::PermissionDenied));
        }
        stream
            .set_nonblocking(true)
            .map_err(|cause| io_error(ctx, cause, PlatformPhase::Ipc, false))?;
        Ok(Self {
            stream,
            peer,
            sent: false,
            received: false,
        })
    }

    pub fn peer(&self) -> PeerObservation {
        PeerObservation {
            owner_identity: self.peer.0.to_string().into_bytes(),
            process_identity: Some(self.peer.1.to_string().into_bytes()),
            mechanism: PeerMechanism::UnixPeerCredentials,
        }
    }

    pub fn read_frame(&mut self, ctx: &PlatformContext) -> Result<Vec<u8>, PlatformError> {
        if self.received {
            return Err(failure(ctx, PlatformErrorCode::Corrupt));
        }
        self.received = true;
        let mut header = [0; 4];
        self.read_exact(&mut header, ctx)?;
        let length = u64::from(u32::from_be_bytes(header));
        if length == 0 || length > MAX_FRAME.min(ctx.max_read_bytes) {
            return Err(failure(ctx, PlatformErrorCode::BudgetExceeded));
        }
        let mut bytes = vec![0; length as usize];
        self.read_exact(&mut bytes, ctx)?;
        Ok(bytes)
    }

    pub fn write_frame(
        &mut self,
        frame: &[u8],
        ctx: &PlatformContext,
    ) -> Result<(), PlatformError> {
        if self.sent {
            return Err(failure(ctx, PlatformErrorCode::Corrupt));
        }
        if frame.is_empty() || frame.len() as u64 > MAX_FRAME.min(ctx.max_write_bytes) {
            return Err(failure(ctx, PlatformErrorCode::BudgetExceeded));
        }
        self.sent = true;
        self.write_all(&(frame.len() as u32).to_be_bytes(), ctx)?;
        self.write_all(frame, ctx)
    }

    fn read_exact(
        &mut self,
        mut data: &mut [u8],
        ctx: &PlatformContext,
    ) -> Result<(), PlatformError> {
        while !data.is_empty() {
            let count = self.transfer(PollFlags::IN, ctx, |mut stream| stream.read(data))?;
            if count == 0 {
                return Err(failure(ctx, PlatformErrorCode::Corrupt));
            }
            data = &mut data[count..];
        }
        Ok(())
    }

    fn write_all(&mut self, mut data: &[u8], ctx: &PlatformContext) -> Result<(), PlatformError> {
        while !data.is_empty() {
            let count = self.transfer(PollFlags::OUT, ctx, |mut stream| stream.write(data))?;
            if count == 0 {
                return Err(failure(ctx, PlatformErrorCode::Io));
            }
            data = &data[count..];
        }
        Ok(())
    }

    fn transfer(
        &self,
        event: PollFlags,
        ctx: &PlatformContext,
        mut operation: impl FnMut(&UnixStream) -> std::io::Result<usize>,
    ) -> Result<usize, PlatformError> {
        let phase = PlatformPhase::Ipc;
        loop {
            timeout(ctx)?;
            match operation(&self.stream) {
                Ok(count) => return Ok(count),
                Err(cause) if cause.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(cause) if cause.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(cause) => return Err(io_error(ctx, cause, phase, false)),
            }
            // Darwin can reject a timeout socket option after the peer has
            // closed even when its reply is still buffered for reading.
            let wait = Timespec::try_from(timeout(ctx)?)
                .map_err(|_| failure(ctx, PlatformErrorCode::BudgetExceeded))?;
            let mut fds = [PollFd::new(&self.stream, event)];
            match poll(&mut fds, Some(&wait)) {
                Ok(0) => return Err(failure(ctx, PlatformErrorCode::Deadline)),
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(cause) => return Err(native_error(ctx, cause, phase, false)),
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn peer(stream: &UnixStream, ctx: &PlatformContext) -> Result<(u32, u32), PlatformError> {
    let credentials = net::sockopt::socket_peercred(stream)
        .map_err(|cause| native_error(ctx, cause, PlatformPhase::Ipc, false))?;
    Ok((
        credentials.uid.as_raw(),
        credentials.pid.as_raw_nonzero().get() as u32,
    ))
}

#[cfg(target_os = "macos")]
fn peer(stream: &UnixStream, ctx: &PlatformContext) -> Result<(u32, u32), PlatformError> {
    use std::os::fd::AsFd;
    migra_platform_sys::macos::unix_peer(stream.as_fd())
        .map_err(|cause| io_error(ctx, cause, PlatformPhase::Ipc, false))
}

fn timeout(ctx: &PlatformContext) -> Result<Duration, PlatformError> {
    live(ctx, PlatformPhase::Ipc)?;
    let remaining = ctx
        .deadline_monotonic_ns
        .ok_or_else(|| failure(ctx, PlatformErrorCode::Deadline))?
        .saturating_sub(monotonic_ns());
    if remaining == 0 {
        return Err(failure(ctx, PlatformErrorCode::Deadline));
    }
    Ok(Duration::from_nanos(remaining))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NativeOperationId, NativePath, RootMode, RootOpen, unix::Directory};
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;

    fn context() -> PlatformContext {
        PlatformContext {
            operation_id: NativeOperationId(b"ipc-fixture".to_vec()),
            deadline_monotonic_ns: Some(monotonic_ns() + 2_000_000_000),
            max_entries: 32,
            max_read_bytes: 32,
            max_write_bytes: 32,
            max_processes: 0,
        }
    }

    #[test]
    fn framed_control_checks_the_native_peer_and_honors_message_bounds() {
        let identity = format!("{}-{}", std::process::id(), monotonic_ns());
        let temp = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("migra-control-{identity}"));
        let root = Directory::open(RootOpen {
            path: NativePath::Unix {
                bytes: temp.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::CreatePrivateIfAbsent,
            ctx: context(),
        })
        .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        let root = ManagedDirectory::admit(root, &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        let key = Sha256::digest(identity.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let listener = ControlListener::bind(&root, &key, &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        assert!(matches!(
            ControlListener::bind(&root, &key, &context()),
            Err(error) if error.code == PlatformErrorCode::AlreadyExists
        ));
        let mut client = ControlChannel::connect(&root, &key, &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        let mut server = listener
            .accept(&context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code))
            .expect("queued connection");
        assert_eq!(
            server.peer().process_identity,
            Some(std::process::id().to_string().into_bytes())
        );
        assert_eq!(server.peer().mechanism, PeerMechanism::UnixPeerCredentials);
        assert!(
            matches!(client.write_frame(&[0; 33], &context()), Err(error) if error.code == PlatformErrorCode::BudgetExceeded)
        );
        client
            .write_frame(b"ping", &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        assert_eq!(
            server
                .read_frame(&context())
                .unwrap_or_else(|cause| panic!("{:?}", cause.code)),
            b"ping"
        );
        assert!(server.read_frame(&context()).is_err());
        server
            .write_frame(b"ready", &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        drop(server);
        assert_eq!(
            client
                .read_frame(&context())
                .unwrap_or_else(|cause| panic!("{:?}", cause.code)),
            b"ready"
        );

        let mut waiting = ControlChannel::connect(&root, &key, &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        let silent = listener
            .accept(&context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code))
            .expect("second queued connection");
        let mut short = context();
        short.deadline_monotonic_ns = Some(monotonic_ns() + 20_000_000);
        assert!(
            matches!(waiting.read_frame(&short), Err(error) if error.code == PlatformErrorCode::Deadline)
        );
        drop(silent);
        drop(listener);
        drop(root);
        std::fs::remove_dir(temp).unwrap();
    }
}
