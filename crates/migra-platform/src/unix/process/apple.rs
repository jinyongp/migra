use super::*;
use crate::unix::executable::LaunchStage;
use rustix::process::{Pid, Signal, WaitOptions, WaitStatus, kill_process, waitpid};
use std::{ffi::CString, os::fd::AsFd};

pub struct Child {
    pid: Pid,
    stage: Option<LaunchStage>,
    finished: Option<WaitResult>,
    stdin: Option<OwnedFd>,
    stdout: Option<OwnedFd>,
    stderr: Option<OwnedFd>,
}

enum Input<'a> {
    Closed,
    Bytes(&'a [u8]),
    Conversation,
}

pub fn spawn(request: LaunchRequest) -> SpawnResult<Child> {
    launch(request, Input::Closed)
}

pub fn spawn_with_input(request: LaunchRequest, bytes: &[u8]) -> SpawnResult<Child> {
    launch(request, Input::Bytes(bytes))
}

pub fn spawn_conversation(request: LaunchRequest) -> SpawnResult<Child> {
    launch(request, Input::Conversation)
}

fn duplicate(fd: impl AsFd, ctx: &PlatformContext) -> Result<OwnedFd, PlatformError> {
    rustix::io::fcntl_dupfd_cloexec(fd, 3)
        .map_err(|cause| native_error(ctx, cause, PlatformPhase::Opened, false))
}

fn pipe(ctx: &PlatformContext) -> Result<(OwnedFd, OwnedFd), PlatformError> {
    let (reader, writer) =
        std::io::pipe().map_err(|cause| io_error(ctx, cause, PlatformPhase::Opened, false))?;
    Ok((duplicate(&reader, ctx)?, duplicate(&writer, ctx)?))
}

fn launch(mut request: LaunchRequest, input: Input<'_>) -> SpawnResult<Child> {
    let ctx = &request.ctx;
    let invalid = || {
        error(
            ctx,
            PlatformErrorCode::InvalidPath,
            PlatformPhase::BeforeOpen,
            false,
        )
    };
    let prepare = || {
        admission(&request)?;
        let path = request.executable.launch_path(ctx)?;
        let executable = CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid())?;
        let argv: Vec<_> = std::iter::once(Ok(executable.clone()))
            .chain(
                request
                    .argv
                    .iter()
                    .map(|value| CString::new(value.as_bytes()).map_err(|_| invalid())),
            )
            .collect::<Result<_, _>>()?;
        let env: Vec<_> = request
            .environment
            .iter()
            .map(|(name, value)| {
                CString::new([name.as_bytes(), b"=", value.as_bytes()].concat())
                    .map_err(|_| invalid())
            })
            .collect::<Result<_, _>>()?;
        let (input_reader, stdin) = match input {
            Input::Closed => {
                let fd = fs::open(
                    "/dev/null",
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )
                .map_err(|cause| native_error(ctx, cause, PlatformPhase::Opened, false))?;
                (duplicate(&fd, ctx)?, None)
            }
            Input::Bytes(bytes) => (
                duplicate(&request.executable.stage.stdin(bytes, ctx)?, ctx)?,
                None,
            ),
            Input::Conversation => {
                let (reader, writer) = pipe(ctx)?;
                (reader, Some(writer))
            }
        };
        let (stdout, output_writer) = pipe(ctx)?;
        let (stderr, error_writer) = pipe(ctx)?;
        live(ctx, PlatformPhase::BeforeOpen)?;
        Ok((
            executable,
            argv,
            env,
            [input_reader, output_writer, error_writer],
            stdin,
            stdout,
            stderr,
        ))
    };
    let (executable, args, environment, streams, stdin, stdout, stderr) = match prepare() {
        Ok(values) => values,
        Err(error) => return SpawnResult::Rejected { error },
    };
    let pid = match migra_platform_sys::macos::spawn(
        &executable,
        &args,
        &environment,
        request.cwd.fd.as_fd(),
        streams.each_ref().map(AsFd::as_fd),
    ) {
        Ok(pid) => Pid::from_raw(pid),
        Err(_) => None,
    };
    let Some(pid) = pid else {
        request.executable.stage.retain = true;
        return SpawnResult::Unknown {
            operation_id: request.ctx.operation_id,
        };
    };
    let executable_sha256 = *request.executable.sha256();
    SpawnResult::Spawned {
        child: Child {
            pid,
            stage: Some(request.executable.stage),
            finished: None,
            stdin,
            stdout: Some(stdout),
            stderr: Some(stderr),
        },
        observation: ProcessObservation {
            process_identity: pid.as_raw_nonzero().get().to_be_bytes().to_vec(),
            started_monotonic_ns: monotonic_ns(),
            executable_sha256,
        },
    }
}

fn status(value: WaitStatus) -> WaitResult {
    if let Some(code) = value.exit_status() {
        WaitResult::Exited { code }
    } else if let Some(signal) = value.terminating_signal() {
        WaitResult::Signaled { signal }
    } else {
        WaitResult::Unknown
    }
}

impl Child {
    pub fn supports_stop(&self) -> bool {
        self.finished.is_none()
    }

    pub fn observe(&mut self, ctx: &PlatformContext) -> Result<WaitResult, PlatformError> {
        live(ctx, PlatformPhase::SpawnRequested)?;
        if let Some(finished) = &self.finished {
            return Ok(*finished);
        }
        match waitpid(Some(self.pid), WaitOptions::NOHANG) {
            Ok(Some((_, result))) => {
                let result = status(result);
                self.finished = Some(result);
                Ok(result)
            }
            Ok(None) => Ok(WaitResult::StillRunning),
            Err(cause) => Err(native_error(
                ctx,
                cause,
                PlatformPhase::SpawnRequested,
                true,
            )),
        }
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
            Ok(WaitResult::StillRunning) => {}
            Ok(status @ (WaitResult::Exited { .. } | WaitResult::Signaled { .. })) => {
                return StopResult::AlreadyExited { status };
            }
            Ok(WaitResult::Unknown) => return StopResult::Unknown,
            Err(error) => return StopResult::Rejected { error },
        }
        // An unreaped child still owns its PID if it exits between observation
        // and the signal. No other thread in this provider can reap this PID.
        let signal = match request.kind {
            StopKind::Interrupt => Signal::INT,
            StopKind::Terminate => Signal::TERM,
            StopKind::Kill => Signal::KILL,
        };
        match kill_process(self.pid, signal) {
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
            PipeName::Stdout => self.stdout.take(),
            PipeName::Stderr => self.stderr.take(),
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
        let fd = self.stdin.take().ok_or_else(|| {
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

    pub fn close(mut self, ctx: &PlatformContext) -> Result<WaitResult, PlatformError> {
        self.observe(ctx)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        let Some(mut stage) = self.stage.take() else {
            return;
        };
        if self.finished.is_some() {
            return;
        }
        let pid = self.pid;
        stage.retain = true;
        let _ = std::thread::Builder::new()
            .name("migra-child-reaper".into())
            .spawn(move || {
                loop {
                    match waitpid(Some(pid), WaitOptions::empty()) {
                        Ok(Some(_)) => {
                            stage.retain = false;
                            break;
                        }
                        Err(rustix::io::Errno::INTR) => continue,
                        _ => break,
                    }
                }
                drop(stage);
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn launch_fixture() {
        if std::env::var_os("MIGRA_MACOS_LAUNCH_FIXTURE").is_none() {
            return;
        }
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        assert_eq!(input, "fixture-input");
        assert!(std::env::var_os("HOME").is_none());
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            cwd.as_os_str(),
            std::env::var_os("MIGRA_MACOS_LAUNCH_FIXTURE").unwrap()
        );
    }

    #[test]
    fn verified_child_receives_the_selected_environment_directory_and_input() {
        let current = std::env::current_exe().unwrap().canonicalize().unwrap();
        let bytes = std::fs::read(&current).unwrap();
        let deadline = monotonic_ns() + 15_000_000_000;
        let context = || PlatformContext {
            operation_id: NativeOperationId(b"macos-launch-fixture".to_vec()),
            deadline_monotonic_ns: Some(deadline),
            max_read_bytes: bytes.len() as u64,
            max_write_bytes: bytes.len() as u64,
            max_entries: 128,
            max_processes: 1,
        };
        let open = |path: &std::path::Path| {
            Directory::open(RootOpen {
                path: NativePath::Unix {
                    bytes: path.as_os_str().as_bytes().to_vec(),
                },
                mode: RootMode::ExistingReadOnly,
                ctx: context(),
            })
            .unwrap_or_else(|cause| panic!("{:?}", cause.code))
        };
        let root = open(current.parent().unwrap());
        let executable = root
            .seal_executable(ExecutableOpen {
                relative: RelativePath {
                    segments: vec![NativePath::Unix {
                        bytes: current.file_name().unwrap().as_bytes().to_vec(),
                    }],
                },
                expected_sha256: Sha256::digest(&bytes).into(),
                expected_length: bytes.len() as u64,
                ctx: context(),
            })
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        let directory = std::env::temp_dir().canonicalize().unwrap();
        let SpawnResult::Spawned { mut child, .. } = spawn_with_input(
            LaunchRequest {
                executable,
                cwd: open(&directory),
                argv: ["--exact", "unix::process::apple::tests::launch_fixture"]
                    .map(OsString::from)
                    .into(),
                environment: [(
                    "MIGRA_MACOS_LAUNCH_FIXTURE".into(),
                    directory.into_os_string(),
                )]
                .into(),
                ctx: context(),
            },
            b"fixture-input",
        ) else {
            panic!("Mac fixture did not start")
        };
        let status = child
            .wait(&context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        assert_eq!(status, WaitResult::Exited { code: 0 });
        let mut stdout = child
            .take_pipe(PipeName::Stdout, &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        let output = stdout
            .read(4096, &context())
            .unwrap_or_else(|cause| panic!("{:?}", cause.code));
        assert!(String::from_utf8_lossy(&output.bytes).contains("1 passed"));
    }
}
