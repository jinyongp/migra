//! Owner-bound local control channels and bounded, single-frame exchanges.
use super::*;
use migra_platform_sys::windows::{pipes, process_user};
use std::{os::windows::io::OwnedHandle, sync::Mutex, time::Duration};

const MAX_FRAME: u64 = 65_536;

pub struct ControlListener {
    endpoint: [u8; 16],
    owner: Vec<u8>,
    waiting: Mutex<File>,
}

pub struct ControlChannel {
    file: File,
    _peer_handle: OwnedHandle,
    owner: Vec<u8>,
    peer_id: u32,
    sent: bool,
    received: bool,
}

fn address(
    root: &catalog::ManagedDirectory,
    key: &str,
    ctx: &PlatformContext,
) -> Result<([u8; 16], catalog::OwnerObservation), PlatformError> {
    let phase = PlatformPhase::Ipc;
    live(ctx, phase)?;
    if key.len() != 64
        || !key
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
    }
    let owner = root.observe_owner(ctx)?;
    let NativeObjectKey::Windows {
        volume_serial,
        file_id,
    } = &owner.directory
    else {
        return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
    };
    let mut digest = Sha256::new();
    digest.update(b"migra/windows/control/v1\0");
    digest.update(volume_serial.to_be_bytes());
    digest.update(file_id);
    digest.update(owner.creation_time.to_be_bytes());
    digest.update(&owner.owner_sid);
    digest.update(key.as_bytes());
    let bytes = digest.finalize();
    let mut endpoint = [0; 16];
    endpoint.copy_from_slice(&bytes[..16]);
    Ok((endpoint, owner))
}

fn io(ctx: &PlatformContext, cause: std::io::Error) -> PlatformError {
    io_failure(ctx, PlatformPhase::Ipc, cause)
}

impl ControlListener {
    pub fn bind(
        root: &catalog::ManagedDirectory,
        key: &str,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        let (endpoint, owner) = address(root, key, ctx)?;
        if !owner.writable_handle {
            return Err(failure(
                ctx,
                PlatformPhase::Ipc,
                PlatformErrorCode::PermissionDenied,
            ));
        }
        let waiting =
            pipes::listen(&endpoint, pipes::Direction::Duplex).map_err(|cause| io(ctx, cause))?;
        Ok(Self {
            endpoint,
            owner: owner.owner_sid,
            waiting: Mutex::new(waiting),
        })
    }

    pub fn accept(&self, ctx: &PlatformContext) -> Result<Option<ControlChannel>, PlatformError> {
        let phase = PlatformPhase::Ipc;
        live(ctx, phase)?;
        let mut waiting = self
            .waiting
            .lock()
            .map_err(|_| failure(ctx, phase, PlatformErrorCode::Internal))?;
        let outcome = pipes::accept(&waiting).map_err(|cause| io(ctx, cause))?;
        if matches!(outcome, pipes::Acceptance::Listening) {
            return Ok(None);
        }
        let next = pipes::next_instance(&self.endpoint).map_err(|cause| io(ctx, cause))?;
        let file = std::mem::replace(&mut *waiting, next);
        drop(waiting);
        match outcome {
            pipes::Acceptance::Connected => {
                ControlChannel::authenticate(file, true, &self.owner, ctx).map(Some)
            }
            pipes::Acceptance::Closed | pipes::Acceptance::Listening => Ok(None),
        }
    }
}

impl ControlChannel {
    pub fn connect(
        root: &catalog::ManagedDirectory,
        key: &str,
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        let (endpoint, owner) = address(root, key, ctx)?;
        let file =
            pipes::connect(&endpoint, pipes::Direction::Duplex).map_err(|cause| io(ctx, cause))?;
        pipes::make_nonblocking(&file).map_err(|cause| io(ctx, cause))?;
        Self::authenticate(file, false, &owner.owner_sid, ctx)
    }

    fn authenticate(
        file: File,
        listener: bool,
        expected: &[u8],
        ctx: &PlatformContext,
    ) -> Result<Self, PlatformError> {
        let id = || pipes::peer_process(&file, listener).map_err(|cause| io(ctx, cause));
        let peer_id = id()?;
        let (handle, owner) = process_user(peer_id).map_err(|cause| io(ctx, cause))?;
        if owner != expected || id()? != peer_id {
            return Err(failure(
                ctx,
                PlatformPhase::Ipc,
                PlatformErrorCode::PermissionDenied,
            ));
        }
        Ok(Self {
            file,
            _peer_handle: handle,
            owner,
            peer_id,
            sent: false,
            received: false,
        })
    }

    pub fn peer(&self) -> PeerObservation {
        PeerObservation {
            owner_identity: self.owner.clone(),
            process_identity: Some(self.peer_id.to_string().into_bytes()),
            mechanism: PeerMechanism::WindowsNamedPipeIdentity,
        }
    }

    pub fn read_frame(&mut self, ctx: &PlatformContext) -> Result<Vec<u8>, PlatformError> {
        let phase = PlatformPhase::Ipc;
        if self.received {
            return Err(failure(ctx, phase, PlatformErrorCode::Corrupt));
        }
        self.received = true;
        let mut header = [0; 4];
        self.read_exact(&mut header, ctx)?;
        let length = u64::from(u32::from_be_bytes(header));
        if length == 0 || length > MAX_FRAME.min(ctx.max_read_bytes) {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let mut buffer = vec![0; length as usize];
        self.read_exact(&mut buffer, ctx)?;
        Ok(buffer)
    }

    pub fn write_frame(
        &mut self,
        frame: &[u8],
        ctx: &PlatformContext,
    ) -> Result<(), PlatformError> {
        let phase = PlatformPhase::Ipc;
        if self.sent {
            return Err(failure(ctx, phase, PlatformErrorCode::Corrupt));
        }
        if frame.is_empty() || frame.len() as u64 > MAX_FRAME.min(ctx.max_write_bytes) {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        self.sent = true;
        for mut part in [(frame.len() as u32).to_be_bytes().as_slice(), frame] {
            while !part.is_empty() {
                let written = transfer(ctx, || pipes::write(&self.file, part))?;
                part = &part[written..];
            }
        }
        Ok(())
    }

    fn read_exact(
        &self,
        mut buffer: &mut [u8],
        ctx: &PlatformContext,
    ) -> Result<(), PlatformError> {
        while !buffer.is_empty() {
            let count = transfer(ctx, || pipes::read(&self.file, buffer))?;
            if count == 0 {
                return Err(failure(ctx, PlatformPhase::Ipc, PlatformErrorCode::Corrupt));
            }
            buffer = &mut buffer[count..];
        }
        Ok(())
    }
}

fn transfer(
    ctx: &PlatformContext,
    mut run: impl FnMut() -> std::io::Result<usize>,
) -> Result<usize, PlatformError> {
    let phase = PlatformPhase::Ipc;
    if ctx.deadline_monotonic_ns.is_none() {
        return Err(failure(ctx, phase, PlatformErrorCode::Deadline));
    }
    loop {
        live(ctx, phase)?;
        match run() {
            Ok(count) => return Ok(count),
            Err(cause) if cause.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(cause) => return Err(io(ctx, cause)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_channel_preserves_a_reply_across_native_close_and_reaccepts() {
        let ctx = PlatformContext {
            operation_id: NativeOperationId(b"named-control-test".to_vec()),
            deadline_monotonic_ns: Some(monotonic_ns() + 30_000_000_000),
            max_entries: 128,
            max_read_bytes: 65536,
            max_write_bytes: 65536,
            max_processes: 0,
        };
        let mut random = [0; 16];
        random_bytes(&mut random, &ctx).unwrap_or_else(|_| panic!("nonce"));
        let path = std::env::temp_dir().join(format!(
            "migra-native-control-{:032x}",
            u128::from_be_bytes(random),
        ));
        let exchange = || {
            let ctx_copy = || catalog::copy_context(&ctx);
            let directory = Directory::open(RootOpen {
                path: paths::native_path(path.as_os_str()),
                mode: RootMode::CreatePrivateIfAbsent,
                ctx: ctx_copy(),
            })?;
            let root = catalog::ManagedDirectory::admit(directory, &ctx)?;
            let key = "a".repeat(64);
            let listener = ControlListener::bind(&root, &key, &ctx)?;
            assert!(listener.accept(&ctx)?.is_none());
            for _ in 0..2 {
                let mut client = ControlChannel::connect(&root, &key, &ctx)?;
                let mut server = listener.accept(&ctx)?.expect("connected pipe");
                assert_eq!(
                    server.peer().mechanism,
                    PeerMechanism::WindowsNamedPipeIdentity
                );
                client.write_frame(b"hello", &ctx)?;
                assert_eq!(server.read_frame(&ctx)?, b"hello");
                server.write_frame(b"ack", &ctx)?;
                drop(server);
                assert_eq!(client.read_frame(&ctx)?, b"ack");
            }
            Ok::<_, PlatformError>(())
        };
        let result = exchange();
        let cleanup = std::fs::remove_dir(&path);
        result.unwrap_or_else(|cause| {
            panic!("control roundtrip: {:?} {:?}", cause.code, cause.os_code)
        });
        cleanup.expect("remove test directory");
    }
}
