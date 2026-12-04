//! Foreground Windows launch using retained native child and stream handles.
use super::{executable::SealedExecutable, *};
use migra_platform_sys::windows::{self as native, pipes};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{Seek, Write},
    os::windows::{ffi::OsStrExt, io::AsHandle},
    time::Duration,
};

pub struct LaunchRequest {
    pub executable: SealedExecutable,
    pub cwd: Directory,
    pub argv: Vec<OsString>,
    pub environment: BTreeMap<OsString, OsString>,
    pub ctx: PlatformContext,
}

pub struct Child {
    process: native::ChildProcess,
    stdout: Option<File>,
    stderr: Option<File>,
    stdin: Option<File>,
}

pub struct PipeReader {
    file: File,
    consumed: u64,
}

pub struct PipeWriter {
    file: File,
    written: u64,
}

enum Input<'a> {
    Bytes(&'a [u8]),
    Conversation,
}

pub fn spawn(request: LaunchRequest) -> SpawnResult<Child> {
    launch(request, Input::Bytes(&[]))
}

pub fn spawn_with_input(request: LaunchRequest, input: &[u8]) -> SpawnResult<Child> {
    launch(request, Input::Bytes(input))
}

pub fn spawn_conversation(request: LaunchRequest) -> SpawnResult<Child> {
    launch(request, Input::Conversation)
}

fn admit(request: &LaunchRequest) -> Result<(), PlatformError> {
    let ctx = &request.ctx;
    let phase = PlatformPhase::BeforeOpen;
    live(ctx, phase)?;
    let budget = || failure(ctx, phase, PlatformErrorCode::BudgetExceeded);
    if ctx.max_processes == 0
        || request.argv.len().saturating_add(request.environment.len()) as u64 > ctx.max_entries
    {
        return Err(budget());
    }
    let mut bytes = 0u64;
    for value in request.argv.iter().map(OsString::as_os_str).chain(
        request
            .environment
            .iter()
            .flat_map(|(key, value)| [key.as_os_str(), value.as_os_str()]),
    ) {
        for unit in value.encode_wide() {
            if unit == 0 {
                return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
            }
            bytes = bytes.checked_add(2).ok_or_else(budget)?;
        }
        bytes = bytes.checked_add(2).ok_or_else(budget)?;
    }
    if bytes > ctx.max_write_bytes {
        return Err(budget());
    }
    if request
        .environment
        .keys()
        .any(|key| key.is_empty() || key.encode_wide().any(|unit| unit == 61))
    {
        return Err(failure(ctx, phase, PlatformErrorCode::InvalidPath));
    }
    Ok(())
}

fn pair(direction: pipes::Direction, ctx: &PlatformContext) -> Result<(File, File), PlatformError> {
    let phase = PlatformPhase::BeforeOpen;
    let io = |cause| io_failure(ctx, phase, cause);
    let mut id = [0; 16];
    random_bytes(&mut id, ctx)?;
    let parent = pipes::listen(&id, direction).map_err(io)?;
    let child = pipes::connect(&id, direction).map_err(io)?;
    if !matches!(
        pipes::accept(&parent).map_err(io)?,
        pipes::Acceptance::Connected
    ) || pipes::peer_process(&parent, true).map_err(io)? != std::process::id()
    {
        return Err(failure(ctx, phase, PlatformErrorCode::IdentityChanged));
    }
    Ok((parent, child))
}

fn input_file(input: &[u8], ctx: &PlatformContext) -> Result<File, PlatformError> {
    let phase = PlatformPhase::BeforeOpen;
    let io = |cause| io_failure(ctx, phase, cause);
    if input.len() as u64 > ctx.max_write_bytes {
        return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
    }
    let (directory, _) =
        open_absolute(&std::env::temp_dir(), true, false, false, ctx.max_entries).map_err(io)?;
    let mut nonce = [0; 16];
    random_bytes(&mut nonce, ctx)?;
    let name: Vec<u16> = format!(".migra-program-input-{:032x}", u128::from_be_bytes(nonce))
        .encode_utf16()
        .collect();
    let mut file = native::create_process_input(&directory, &name).map_err(io)?;
    for part in input.chunks(65536) {
        live(ctx, phase)?;
        file.write_all(part).map_err(io)?;
    }
    file.rewind().map_err(io)?;
    native::read_only_handle(file.as_handle())
        .map(File::from)
        .map_err(io)
}

struct Streams {
    stdin: File,
    stdout: File,
    stderr: File,
    input: Option<File>,
    output: File,
    errors: File,
}

fn streams(input: Input<'_>, ctx: &PlatformContext) -> Result<Streams, PlatformError> {
    let (output, stdout) = pair(pipes::Direction::Read, ctx)?;
    let (errors, stderr) = pair(pipes::Direction::Read, ctx)?;
    let (input, stdin) = match input {
        Input::Bytes(bytes) => (None, input_file(bytes, ctx)?),
        Input::Conversation => {
            let (parent, child) = pair(pipes::Direction::Write, ctx)?;
            (Some(parent), child)
        }
    };
    Ok(Streams {
        stdin,
        stdout,
        stderr,
        input,
        output,
        errors,
    })
}

fn launch(request: LaunchRequest, input: Input<'_>) -> SpawnResult<Child> {
    let prepared = (|| {
        admit(&request)?;
        let pins = request.cwd.pin_path(&request.ctx)?;
        let streams = streams(input, &request.ctx)?;
        request.executable.file.observe()?;
        live(&request.ctx, PlatformPhase::BeforeOpen)?;
        Ok((pins, streams))
    })();
    let (_pins, streams) = match prepared {
        Ok(value) => value,
        Err(error) => return SpawnResult::Rejected { error },
    };
    let Ok(process) = native::spawn(
        &request.executable.path,
        &request.cwd.path,
        &request.argv,
        &request.environment,
        [
            streams.stdin.as_handle(),
            streams.stdout.as_handle(),
            streams.stderr.as_handle(),
        ],
    ) else {
        return SpawnResult::Unknown {
            operation_id: request.ctx.operation_id,
        };
    };
    let observation = ProcessObservation {
        process_identity: process.id().to_be_bytes().to_vec(),
        started_monotonic_ns: monotonic_ns(),
        executable_sha256: *request.executable.sha256(),
    };
    SpawnResult::Spawned {
        child: Child {
            process,
            stdout: Some(streams.output),
            stderr: Some(streams.errors),
            stdin: streams.input,
        },
        observation,
    }
}

impl Child {
    pub fn supports_stop(&self) -> bool {
        true
    }

    pub fn observe(&mut self, ctx: &PlatformContext) -> Result<WaitResult, PlatformError> {
        let phase = PlatformPhase::SpawnRequested;
        live(ctx, phase)?;
        self.process
            .observe()
            .map(|code| {
                code.map_or(WaitResult::StillRunning, |code| WaitResult::Exited {
                    code: code as i32,
                })
            })
            .map_err(|cause| mark_mutated(io_failure(ctx, phase, cause)))
    }

    pub fn wait(&mut self, ctx: &PlatformContext) -> Result<WaitResult, PlatformError> {
        loop {
            let status = self.observe(ctx)?;
            if status != WaitResult::StillRunning || ctx.deadline_monotonic_ns.is_none() {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub fn request_stop(&mut self, request: StopRequest) -> StopResult {
        match self.observe(&request.ctx) {
            Ok(WaitResult::StillRunning) => {}
            Ok(status) => return StopResult::AlreadyExited { status },
            Err(error) => return StopResult::Rejected { error },
        }
        if request.kind != StopKind::Kill {
            return StopResult::Rejected {
                error: failure(
                    &request.ctx,
                    PlatformPhase::SpawnRequested,
                    PlatformErrorCode::Unsupported,
                ),
            };
        }
        match self.process.terminate(1) {
            Ok(()) => StopResult::Requested,
            Err(_) => StopResult::Unknown,
        }
    }

    pub fn take_pipe(
        &mut self,
        stream: PipeName,
        ctx: &PlatformContext,
    ) -> Result<PipeReader, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        let file = match stream {
            PipeName::Stdout => self.stdout.take(),
            PipeName::Stderr => self.stderr.take(),
            PipeName::Stdin => None,
        }
        .ok_or_else(|| failure(ctx, phase, PlatformErrorCode::Missing))?;
        Ok(PipeReader { file, consumed: 0 })
    }

    pub fn take_stdin(&mut self, ctx: &PlatformContext) -> Result<PipeWriter, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        let file = self
            .stdin
            .take()
            .ok_or_else(|| failure(ctx, phase, PlatformErrorCode::Missing))?;
        Ok(PipeWriter { file, written: 0 })
    }

    pub fn close(mut self, ctx: &PlatformContext) -> Result<WaitResult, PlatformError> {
        self.observe(ctx)
    }
}

impl PipeReader {
    pub fn read(
        &mut self,
        max_bytes: u64,
        ctx: &PlatformContext,
    ) -> Result<NativeChunk, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        if max_bytes == 0 || max_bytes > ctx.max_read_bytes.saturating_sub(self.consumed) {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let mut bytes = vec![0; max_bytes.min(65536) as usize];
        let length =
            pipes::read(&self.file, &mut bytes).map_err(|cause| io_failure(ctx, phase, cause))?;
        bytes.truncate(length);
        let offset = self.consumed;
        self.consumed += length as u64;
        Ok(NativeChunk {
            offset,
            bytes,
            end: length == 0,
        })
    }
}

impl PipeWriter {
    pub fn write(&mut self, bytes: &[u8], ctx: &PlatformContext) -> Result<usize, PlatformError> {
        let phase = PlatformPhase::Opened;
        live(ctx, phase)?;
        if bytes.is_empty() || bytes.len() as u64 > ctx.max_write_bytes.saturating_sub(self.written)
        {
            return Err(failure(ctx, phase, PlatformErrorCode::BudgetExceeded));
        }
        let length = pipes::write(&self.file, &bytes[..bytes.len().min(65536)])
            .map_err(|cause| io_failure(ctx, phase, cause))?;
        self.written += length as u64;
        Ok(length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn echo_fixture() {
        if std::env::var_os("MIGRA_WINDOWS_PROCESS_TEST").is_none() {
            return;
        }
        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .expect("bounded standard input");
        println!("test input: {input}");
        eprintln!("test stderr");
    }

    #[test]
    fn native_launch_feeds_exact_input_and_drains_both_output_streams() {
        let ctx = PlatformContext {
            operation_id: NativeOperationId(b"native-windows-process-test".to_vec()),
            deadline_monotonic_ns: Some(monotonic_ns() + 30_000_000_000),
            max_entries: 128,
            max_read_bytes: 128 * 1024 * 1024,
            max_write_bytes: 128 * 1024 * 1024,
            max_processes: 1,
        };
        let mut nonce = [0; 16];
        random_bytes(&mut nonce, &ctx).unwrap_or_else(|_| panic!("nonce"));
        let root = std::env::temp_dir().join(format!(
            "migra-native-program-{:032x}",
            u128::from_be_bytes(nonce),
        ));
        let result = (|| {
            let context = || catalog::copy_context(&ctx);
            let cwd = Directory::open(RootOpen {
                path: paths::native_path(root.as_os_str()),
                mode: RootMode::CreatePrivateIfAbsent,
                ctx: context(),
            })?;
            let image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
            let digest: Sha256Bytes = Sha256::digest(&image).into();
            let filename = || RelativePath {
                segments: vec![paths::native_path("test.exe".as_ref())],
            };
            let mut stage = cwd.stage_file(context())?;
            stage.append(0, &image)?;
            stage.sync_verified(&digest)?;
            match stage.publish(&cwd, filename()) {
                FsMutation::Applied {
                    durability: NativeDurability::Confirmed { .. },
                    ..
                } => {}
                FsMutation::Rejected { error } => return Err(error),
                _ => panic!("native fixture image publication was not confirmed"),
            }
            let executable = cwd.seal_executable(ExecutableOpen {
                relative: filename(),
                expected_sha256: digest,
                expected_length: image.len() as u64,
                ctx: context(),
            })?;
            let request = LaunchRequest {
                executable,
                cwd,
                argv: [
                    "--exact",
                    "windows::process::tests::echo_fixture",
                    "--nocapture",
                ]
                .into_iter()
                .map(Into::into)
                .collect(),
                environment: [(
                    OsString::from("MIGRA_WINDOWS_PROCESS_TEST"),
                    OsString::from("1"),
                )]
                .into(),
                ctx: context(),
            };
            let mut child = match spawn_with_input(request, b"exact fixture bytes") {
                SpawnResult::Spawned { child, .. } => child,
                SpawnResult::Rejected { error } => return Err(error),
                SpawnResult::Unknown { .. } => panic!("child launch outcome unknown"),
            };
            assert_eq!(child.wait(&ctx)?, WaitResult::Exited { code: 0 });
            let mut read = |kind| -> Result<String, PlatformError> {
                let mut stream = child.take_pipe(kind, &ctx)?;
                let mut bytes = Vec::new();
                loop {
                    let block = stream.read(32768, &ctx)?;
                    bytes.extend_from_slice(&block.bytes);
                    if block.end {
                        return Ok(String::from_utf8(bytes).unwrap());
                    }
                }
            };
            assert!(read(PipeName::Stdout)?.contains("test input: exact fixture bytes"));
            assert!(read(PipeName::Stderr)?.contains("test stderr"));
            Ok::<_, PlatformError>(())
        })();
        let cleanup = std::fs::remove_dir_all(root);
        result
            .unwrap_or_else(|cause| panic!("native launch: {:?} {:?}", cause.code, cause.os_code));
        cleanup.expect("remove test directory");
    }
}
