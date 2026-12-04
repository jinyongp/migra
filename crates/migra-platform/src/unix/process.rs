//! Foreground native child ownership. No shell, ambient environment, process
//! group control, sandbox, detached recovery or target-effect claims.
use super::{executable::SealedExecutable, *};
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::{
    os::{fd::AsRawFd, unix::process::ExitStatusExt},
    process::{Child as StdChild, Command, Stdio},
};

#[cfg(target_os = "macos")]
mod apple;
#[cfg(target_os = "macos")]
pub use apple::{Child, spawn, spawn_conversation, spawn_with_input};

pub struct LaunchRequest {
    pub executable: SealedExecutable,
    pub cwd: Directory,
    pub argv: Vec<OsString>,
    pub environment: BTreeMap<OsString, OsString>,
    pub ctx: PlatformContext,
}
#[cfg(target_os = "linux")]
pub struct Child {
    child: StdChild,
    pidfd: Option<OwnedFd>,
}
pub struct PipeReader {
    file: File,
    offset: u64,
    consumed: u64,
}
pub struct PipeWriter {
    file: File,
    written: u64,
}
fn admission(request: &LaunchRequest) -> Result<(), PlatformError> {
    arguments(&request.ctx, &request.argv, &request.environment)
}
fn arguments(
    ctx: &PlatformContext,
    argv: &[OsString],
    environment: &BTreeMap<OsString, OsString>,
) -> Result<(), PlatformError> {
    live(ctx, PlatformPhase::BeforeOpen)?;
    let reject = |code| error(ctx, code, PlatformPhase::BeforeOpen, false);
    if ctx.max_processes == 0
        || argv
            .len()
            .checked_add(environment.len())
            .is_none_or(|n| n as u64 > ctx.max_entries)
    {
        return Err(reject(PlatformErrorCode::BudgetExceeded));
    }
    let mut bytes = 0u64;
    for value in argv.iter().map(OsString::as_os_str).chain(
        environment
            .iter()
            .flat_map(|(name, value)| [name.as_os_str(), value.as_os_str()]),
    ) {
        if value.as_bytes().contains(&0) {
            return Err(reject(PlatformErrorCode::InvalidPath));
        }
        bytes = bytes
            .checked_add(value.len() as u64)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| reject(PlatformErrorCode::BudgetExceeded))?;
    }
    if bytes > ctx.max_write_bytes {
        return Err(reject(PlatformErrorCode::BudgetExceeded));
    }
    if environment
        .keys()
        .any(|name| name.is_empty() || name.as_bytes().contains(&b'='))
    {
        return Err(reject(PlatformErrorCode::InvalidPath));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
pub fn spawn(request: LaunchRequest) -> SpawnResult<Child> {
    spawn_with_stdin(request, Stdio::null())
}

/// Supply an exact bounded input without a producer thread or a writable pipe
/// inherited by the child. The file is rewound and sealed before launch.
#[cfg(target_os = "linux")]
pub fn spawn_with_input(request: LaunchRequest, input: &[u8]) -> SpawnResult<Child> {
    if let Err(error) = admission(&request) {
        return SpawnResult::Rejected { error };
    }
    match stdin(input, &request.ctx) {
        Ok(input) => spawn_admitted(request, input),
        Err(error) => SpawnResult::Rejected { error },
    }
}

/// Open a bounded request/response transport for a foreground child.
#[cfg(target_os = "linux")]
pub fn spawn_conversation(request: LaunchRequest) -> SpawnResult<Child> {
    spawn_with_stdin(request, Stdio::piped())
}

#[cfg(target_os = "linux")]
fn stdin(input: &[u8], ctx: &PlatformContext) -> Result<Stdio, PlatformError> {
    live(ctx, PlatformPhase::Staged)?;
    if input.len() as u64 > ctx.max_write_bytes {
        return Err(error(
            ctx,
            PlatformErrorCode::BudgetExceeded,
            PlatformPhase::Staged,
            false,
        ));
    }
    let native = |cause| native_error(ctx, cause, PlatformPhase::Staged, false);
    let fd = fs::memfd_create(
        "migra-program-input",
        fs::MemfdFlags::CLOEXEC | fs::MemfdFlags::ALLOW_SEALING,
    )
    .map_err(native)?;
    let file = File::from(fd);
    file.write_all_at(input, 0)
        .map_err(|cause| io_error(ctx, cause, PlatformPhase::Staged, false))?;
    let seals =
        fs::SealFlags::WRITE | fs::SealFlags::SHRINK | fs::SealFlags::GROW | fs::SealFlags::SEAL;
    fs::fcntl_add_seals(&file, seals).map_err(native)?;
    Ok(Stdio::from(file))
}

#[cfg(target_os = "linux")]
fn spawn_with_stdin(request: LaunchRequest, input: Stdio) -> SpawnResult<Child> {
    if let Err(error) = admission(&request) {
        return SpawnResult::Rejected { error };
    }
    spawn_admitted(request, input)
}

#[cfg(target_os = "linux")]
fn spawn_admitted(request: LaunchRequest, input: Stdio) -> SpawnResult<Child> {
    if let Err(error) = live(&request.ctx, PlatformPhase::BeforeOpen) {
        return SpawnResult::Rejected { error };
    }
    let mut command = Command::new(request.executable.launch_path());
    command
        .current_dir(format!("/proc/self/fd/{}", request.cwd.fd.as_raw_fd()))
        .args(&request.argv)
        .env_clear()
        .envs(&request.environment)
        .stdin(input)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Both opened capabilities remain alive through the child's exec. Their
    // CLOEXEC descriptors disappear on successful exec, unlike ambient handles.
    // The caller must persist original launch intent before crossing this point.
    let child = match command.spawn() {
        Ok(child) => child,
        // std does not expose a durable fork/exec effect boundary. An opaque
        // spawn error after requesting launch never authorizes blind replay.
        Err(_) => {
            return SpawnResult::Unknown {
                operation_id: request.ctx.operation_id,
            };
        }
    };
    let pidfd = rustix::process::Pid::from_raw(child.id() as i32).and_then(|pid| {
        rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
    });
    // Correlation bytes are not reconstructed stop authority. Only the retained
    // kernel pidfd may signal this process; unsupported kernels have no PID fallback.
    let mut identity = child.id().to_be_bytes().to_vec();
    if let Some(fd) = &pidfd
        && let Ok(stat) = fs::fstat(fd)
    {
        identity.extend_from_slice(&stat.st_ino.to_be_bytes());
    }
    SpawnResult::Spawned {
        child: Child { child, pidfd },
        observation: ProcessObservation {
            process_identity: identity,
            started_monotonic_ns: monotonic_ns(),
            executable_sha256: *request.executable.sha256(),
        },
    }
}
#[cfg(target_os = "linux")]
fn status(value: std::process::ExitStatus) -> WaitResult {
    if let Some(code) = value.code() {
        WaitResult::Exited { code }
    } else if let Some(signal) = value.signal() {
        WaitResult::Signaled { signal }
    } else {
        WaitResult::Unknown
    }
}
#[cfg(target_os = "linux")]
impl Child {
    pub fn supports_stop(&self) -> bool {
        self.pidfd.is_some()
    }
    pub fn observe(&mut self, ctx: &PlatformContext) -> Result<WaitResult, PlatformError> {
        live(ctx, PlatformPhase::SpawnRequested)?;
        self.child
            .try_wait()
            .map(|value| value.map(status).unwrap_or(WaitResult::StillRunning))
            .map_err(|e| io_error(ctx, e, PlatformPhase::SpawnRequested, true))
    }
    pub fn wait(&mut self, ctx: &PlatformContext) -> Result<WaitResult, PlatformError> {
        loop {
            let observed = self.observe(ctx)?;
            if observed != WaitResult::StillRunning || ctx.deadline_monotonic_ns.is_none() {
                return Ok(observed);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    pub fn request_stop(&mut self, request: StopRequest) -> StopResult {
        match self.observe(&request.ctx) {
            Ok(status @ (WaitResult::Exited { .. } | WaitResult::Signaled { .. })) => {
                return StopResult::AlreadyExited { status };
            }
            Err(error) => return StopResult::Rejected { error },
            _ => {}
        }
        let Some(pidfd) = &self.pidfd else {
            return StopResult::Rejected {
                error: error(
                    &request.ctx,
                    PlatformErrorCode::Unsupported,
                    PlatformPhase::SpawnRequested,
                    false,
                ),
            };
        };
        let signal = match request.kind {
            StopKind::Interrupt => rustix::process::Signal::INT,
            StopKind::Terminate => rustix::process::Signal::TERM,
            StopKind::Kill => rustix::process::Signal::KILL,
        };
        match rustix::process::pidfd_send_signal(pidfd, signal) {
            Ok(()) => StopResult::Requested,
            Err(_) => StopResult::Unknown,
        }
    }
    pub fn take_pipe(
        &mut self,
        stream: PipeName,
        ctx: &PlatformContext,
    ) -> Result<PipeReader, PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        let fd = match stream {
            PipeName::Stdout => self.child.stdout.take().map(OwnedFd::from),
            PipeName::Stderr => self.child.stderr.take().map(OwnedFd::from),
            PipeName::Stdin => None,
        }
        .ok_or_else(|| {
            error(
                ctx,
                PlatformErrorCode::Missing,
                PlatformPhase::Opened,
                false,
            )
        })?;
        nonblocking(&fd, ctx)?;
        Ok(PipeReader {
            file: fd.into(),
            offset: 0,
            consumed: 0,
        })
    }
    pub fn take_stdin(&mut self, ctx: &PlatformContext) -> Result<PipeWriter, PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        let fd = self.child.stdin.take().map(OwnedFd::from).ok_or_else(|| {
            error(
                ctx,
                PlatformErrorCode::Missing,
                PlatformPhase::Opened,
                false,
            )
        })?;
        nonblocking(&fd, ctx)?;
        Ok(PipeWriter {
            file: fd.into(),
            written: 0,
        })
    }
    /// Closing the local handle is not process termination, target rollback,
    /// guard release, or durable detached-run acceptance.
    pub fn close(mut self, ctx: &PlatformContext) -> Result<WaitResult, PlatformError> {
        self.observe(ctx)
    }
}

fn nonblocking(fd: &OwnedFd, ctx: &PlatformContext) -> Result<(), PlatformError> {
    let native = |cause| native_error(ctx, cause, PlatformPhase::Opened, false);
    let flags = fs::fcntl_getfl(fd).map_err(native)?;
    fs::fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(native)
}

impl PipeWriter {
    /// A short write advances only the bytes accepted by the kernel.
    pub fn write(&mut self, bytes: &[u8], ctx: &PlatformContext) -> Result<usize, PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        let remaining = ctx.max_write_bytes.saturating_sub(self.written);
        if bytes.is_empty() || bytes.len() as u64 > remaining {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        let length = rustix::io::write(&self.file, bytes)
            .map_err(|cause| native_error(ctx, cause, PlatformPhase::Opened, false))?;
        self.written += length as u64;
        Ok(length)
    }
}
impl PipeReader {
    pub fn read(
        &mut self,
        max_bytes: u64,
        ctx: &PlatformContext,
    ) -> Result<NativeChunk, PlatformError> {
        live(ctx, PlatformPhase::Opened)?;
        let remaining = ctx.max_read_bytes.saturating_sub(self.consumed);
        if max_bytes == 0 || max_bytes > remaining {
            return Err(error(
                ctx,
                PlatformErrorCode::BudgetExceeded,
                PlatformPhase::Opened,
                false,
            ));
        }
        let mut bytes = vec![0; max_bytes.min(65536) as usize];
        let length = rustix::io::read(&self.file, &mut bytes)
            .map_err(|e| native_error(ctx, e, PlatformPhase::Opened, false))?;
        bytes.truncate(length);
        let offset = self.offset;
        self.offset += length as u64;
        self.consumed += length as u64;
        Ok(NativeChunk {
            offset,
            bytes,
            end: length == 0,
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    #[test]
    fn process_input_rejects_nul_invalid_environment_and_exhausted_budgets_before_spawn() {
        let mut ctx = PlatformContext {
            operation_id: NativeOperationId(vec![1]),
            deadline_monotonic_ns: None,
            max_read_bytes: 100,
            max_write_bytes: 100,
            max_entries: 4,
            max_processes: 1,
        };
        let env = BTreeMap::from([(OsString::from("LANG"), OsString::from("C.UTF-8"))]);
        assert!(arguments(&ctx, &["$HOME; echo $(secret)".into()], &env).is_ok());
        assert!(
            matches!(arguments(&ctx, &[OsString::from("\0")], &env), Err(e) if e.code == PlatformErrorCode::InvalidPath)
        );
        for key in ["", "NAME=VALUE"] {
            assert!(
                matches!(arguments(&ctx, &[], &BTreeMap::from([(key.into(), "x".into())])), Err(e) if e.code == PlatformErrorCode::InvalidPath)
            );
        }
        ctx.max_processes = 0;
        assert!(
            matches!(arguments(&ctx, &[], &env), Err(e) if e.code == PlatformErrorCode::BudgetExceeded)
        );
        ctx.max_processes = 1;
        ctx.max_write_bytes = 1;
        assert!(
            matches!(arguments(&ctx, &[], &env), Err(e) if e.code == PlatformErrorCode::BudgetExceeded)
        );
        ctx.max_write_bytes = 100;
        ctx.max_entries = 0;
        assert!(
            matches!(arguments(&ctx, &[], &env), Err(e) if e.code == PlatformErrorCode::BudgetExceeded)
        );
    }
}
