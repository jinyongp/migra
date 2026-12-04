//! One authorized, negotiated exchange on the same exact foreground child.
use super::*;
use wire::{
    execution::{
        AdapterRpcSuccess, CompileResult, CompileRpcRequest, EffectObservation, InspectResult,
        InspectRpcRequest, Inspection, ObserveResult, ObserveRpcRequest, Role, STDIO_INSPECT_MINOR,
        STDIO_MAX_FRAME_BYTES, WriterReport,
        stdio::{decode_frame, decode_initialize_response},
    },
    protocol::FrozenProtocolArtifact,
};

pub type AdapterObserveOutcome = AdapterExchangeOutcome<Box<EffectObservation>>;
pub type AdapterCompileOutcome = AdapterExchangeOutcome<Box<WriterReport>>;
pub type AdapterInspectOutcome = AdapterExchangeOutcome<Box<Inspection>>;

pub enum AdapterExchangeOutcome<R> {
    Completed {
        response: R,
        process: ProcessObservation,
        stderr_bytes: u64,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        operation: OperationId,
        code: ErrorCode,
    },
}

struct Method<'a, M> {
    role: Role,
    min_minor: u64,
    id: &'a wire::OpaqueId,
    request: &'a M,
}

impl RegisteredProgram {
    pub async fn observe_adapter(
        &self,
        request: ProgramLaunch<'_>,
        descriptor: &FrozenProtocolArtifact,
        observe: &ObserveRpcRequest,
        issue: &(impl Fn(ErrorCode, &CallContext) -> PortError + Sync),
    ) -> AdapterObserveOutcome {
        self.exchange(
            request,
            descriptor,
            Method {
                role: Role::Inspect,
                min_minor: 0,
                id: &observe.id,
                request: observe,
            },
            issue,
            |result: ObserveResult| {
                (result.observation.attempt == observe.params.attempt)
                    .then(|| Box::new(result.observation))
            },
        )
        .await
    }

    pub async fn compile_adapter(
        &self,
        request: ProgramLaunch<'_>,
        descriptor: &FrozenProtocolArtifact,
        compile: &CompileRpcRequest,
        issue: &(impl Fn(ErrorCode, &CallContext) -> PortError + Sync),
    ) -> AdapterCompileOutcome {
        self.exchange(
            request,
            descriptor,
            Method {
                role: Role::Writer,
                min_minor: 0,
                id: &compile.id,
                request: compile,
            },
            issue,
            |result: CompileResult| {
                let attempt = match &result.result {
                    WriterReport::Complete { result } => &result.compile_attempt,
                    WriterReport::Running {
                        compile_attempt, ..
                    }
                    | WriterReport::Failed {
                        compile_attempt, ..
                    }
                    | WriterReport::Unknown {
                        compile_attempt, ..
                    } => compile_attempt,
                    WriterReport::Rejected { .. } => &compile.params.compile_attempt,
                };
                (attempt == &compile.params.compile_attempt).then(|| Box::new(result.result))
            },
        )
        .await
    }

    pub async fn inspect_adapter(
        &self,
        request: ProgramLaunch<'_>,
        descriptor: &FrozenProtocolArtifact,
        inspect: &InspectRpcRequest,
        issue: &(impl Fn(ErrorCode, &CallContext) -> PortError + Sync),
    ) -> AdapterInspectOutcome {
        self.exchange(
            request,
            descriptor,
            Method {
                role: Role::Inspect,
                min_minor: STDIO_INSPECT_MINOR,
                id: &inspect.id,
                request: inspect,
            },
            issue,
            |result: InspectResult| {
                (result.inspection.target == inspect.params.target)
                    .then(|| Box::new(result.inspection))
            },
        )
        .await
    }

    async fn exchange<M: serde::Serialize + Sync, R: serde::de::DeserializeOwned, T>(
        &self,
        request: ProgramLaunch<'_>,
        descriptor: &FrozenProtocolArtifact,
        method: Method<'_, M>,
        issue: &(impl Fn(ErrorCode, &CallContext) -> PortError + Sync),
        validate: impl FnOnce(R) -> Option<T>,
    ) -> AdapterExchangeOutcome<T> {
        use AdapterExchangeOutcome as Outcome;
        let reject = |code| Outcome::Rejected {
            error: issue(code, request.call),
        };
        let unknown = |code| Outcome::Unknown {
            operation: request.operation.clone(),
            code,
        };
        let (initialize, operations) = match self.probe_parameters(&request, descriptor) {
            Ok(parameters) => parameters,
            Err(code) => return reject(code),
        };
        if initialize.params.role != method.role {
            return reject(ErrorCode::Unsupported);
        }
        if method.id.0.is_empty() || *method.id == initialize.id {
            return reject(ErrorCode::InvalidInput);
        }
        let mut message = match serde_json::to_vec(method.request) {
            Ok(bytes) => bytes,
            Err(_) => return reject(ErrorCode::InvalidInput),
        };
        message.push(b'\n');
        if decode_frame(&message).is_err() {
            return reject(ErrorCode::BudgetExceeded);
        }
        let mut full_input = request.message.to_vec();
        full_input.extend_from_slice(&message);
        let executable = match self.prepare(&request, &full_input, issue).await {
            Ok((LaunchClaim::First, executable)) => executable,
            Ok((LaunchClaim::Original, _)) => return unknown(ErrorCode::Conflict),
            Err(error) if error.retry == migra_core::Retry::ReconcileFirst => {
                return unknown(error.code);
            }
            Err(error) => return Outcome::Rejected { error },
        };
        let io_context = |max_write| {
            context(
                request.call,
                request.operation.as_str(),
                self.io.output + 1,
                max_write,
            )
        };
        let permit = request.permit();
        let launch = LaunchRequest {
            executable,
            cwd: request.working_directory,
            argv: self.program.arguments.iter().map(Into::into).collect(),
            environment: self
                .program
                .public_environment
                .iter()
                .map(|(name, value)| (name.into(), value.into()))
                .collect(),
            ctx: io_context(self.io.input.max(MAX_POLICY_BYTES)),
        };
        let (mut child, process) = match process::spawn_conversation(launch) {
            SpawnResult::Spawned { child, observation } => (child, observation),
            SpawnResult::Rejected { error } => return reject(super::platform(error)),
            SpawnResult::Unknown { .. } => return unknown(ErrorCode::Unavailable),
        };
        let result = async {
            let mut read = Output::new(&mut child, io_context(0), self.io.output)?;
            let write_ctx = io_context(self.io.input);
            let mut stdin = child.take_stdin(&write_ctx).map_err(super::platform)?;
            read.send(&mut stdin, request.message, &write_ctx)?;
            let negotiated = decode_initialize_response(&read.frame()?, &initialize, &operations)
                .map_err(|_| ErrorCode::IntegrityFailed)?;
            if negotiated.protocol_minor.0 < method.min_minor {
                return Err(ErrorCode::Unsupported);
            }
            self.authorize(permit, issue)
                .await
                .map_err(|error| error.code)?;
            read.send(&mut stdin, &message, &write_ctx)?;
            drop(stdin);
            let response: AdapterRpcSuccess<R> = serde_json::from_value(
                decode_frame(&read.frame()?).map_err(|_| ErrorCode::IntegrityFailed)?,
            )
            .map_err(|_| ErrorCode::IntegrityFailed)?;
            if response.id != *method.id {
                return Err(ErrorCode::IntegrityFailed);
            }
            let response = validate(response.result).ok_or(ErrorCode::IntegrityFailed)?;
            read.finish(&mut child)?;
            Ok((response, read.stderr_bytes))
        }
        .await;
        match result {
            Ok((response, stderr_bytes)) => Outcome::Completed {
                response,
                process,
                stderr_bytes,
            },
            Err(code) => {
                let cleanup = || PlatformContext {
                    deadline_monotonic_ns: Some(local::monotonic_ns().saturating_add(250_000_000)),
                    ..context(request.call, request.operation.as_str(), 0, 0)
                };
                let _ = child.request_stop(StopRequest {
                    kind: StopKind::Kill,
                    ctx: cleanup(),
                });
                let _ = child.wait(&cleanup());
                unknown(code)
            }
        }
    }
}

struct Output {
    ctx: PlatformContext,
    stdout: Option<PipeReader>,
    stderr: Option<PipeReader>,
    limit: u64,
    bytes: u64,
    stderr_bytes: u64,
}

impl Output {
    fn new(child: &mut Child, ctx: PlatformContext, limit: u64) -> Result<Self, ErrorCode> {
        let stdout = child.take_pipe(PipeName::Stdout, &ctx).map_err(platform)?;
        let stderr = child.take_pipe(PipeName::Stderr, &ctx).map_err(platform)?;
        Ok(Self {
            ctx,
            stdout: Some(stdout),
            stderr: Some(stderr),
            limit,
            bytes: 0,
            stderr_bytes: 0,
        })
    }

    fn pump(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let stdout = drain(&mut self.stdout, self.bytes, self.limit, &self.ctx)?
            .map_or_else(Vec::new, |chunk| chunk.bytes);
        self.bytes += stdout.len() as u64;
        if let Some(chunk) = drain(&mut self.stderr, self.bytes, self.limit, &self.ctx)? {
            self.bytes += chunk.bytes.len() as u64;
            self.stderr_bytes += chunk.bytes.len() as u64;
        }
        Ok(stdout)
    }

    fn send(
        &mut self,
        stdin: &mut process::PipeWriter,
        mut bytes: &[u8],
        ctx: &PlatformContext,
    ) -> Result<(), ErrorCode> {
        while !bytes.is_empty() {
            match stdin.write(bytes, ctx) {
                Ok(0) => return Err(ErrorCode::Unavailable),
                Ok(written) => bytes = &bytes[written..],
                Err(error) if error.code == PlatformErrorCode::Busy => {
                    if !self.pump()?.is_empty() {
                        return Err(ErrorCode::IntegrityFailed);
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => return Err(platform(error)),
            }
        }
        Ok(())
    }

    fn frame(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let mut frame = Vec::new();
        loop {
            let chunk = self.pump()?;
            if frame.len().saturating_add(chunk.len()) > STDIO_MAX_FRAME_BYTES as usize + 2 {
                return Err(ErrorCode::BudgetExceeded);
            }
            frame.extend_from_slice(&chunk);
            if let Some(end) = chunk.iter().position(|byte| *byte == b'\n') {
                return if end + 1 == chunk.len() {
                    Ok(frame)
                } else {
                    Err(ErrorCode::IntegrityFailed)
                };
            }
            if self.stdout.is_none() {
                return Err(ErrorCode::Unavailable);
            }
            if chunk.is_empty() {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    fn finish(&mut self, child: &mut Child) -> Result<(), ErrorCode> {
        loop {
            if !self.pump()?.is_empty() {
                return Err(ErrorCode::IntegrityFailed);
            }
            match child.observe(&self.ctx).map_err(platform)? {
                WaitResult::Exited { code: 0 }
                    if self.stdout.is_none() && self.stderr.is_none() =>
                {
                    return Ok(());
                }
                WaitResult::StillRunning | WaitResult::Exited { code: 0 } => (),
                _ => return Err(ErrorCode::Unavailable),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
