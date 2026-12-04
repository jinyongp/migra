//! Execute a registered native image under current program authorization.
use migra_app::{
    execution::{
        AuthHandle, AuthorizationDecision, AuthorizationPort, AuthorizationRecheck, DeniedVerdict,
    },
    foundation::{CallContext, PortError, PortFuture},
};
use migra_contracts as wire;
use migra_core::{
    ErrorCode, OperationId,
    execution::{ActorScope, AuthorizationAction, AuthorizationScope, TrustedProgram},
};
use migra_platform::{
    ExecutableOpen, NativeOperationId, PipeName, PlatformContext, PlatformError, PlatformErrorCode,
    ProcessObservation, ReadOpen, RelativePath, RootMode, SpawnResult, StopKind, StopRequest,
    WaitResult,
    local::{
        self, Directory,
        catalog::ManagedDirectory,
        process::{self, Child, LaunchRequest, PipeReader},
    },
    paths::native_path,
};
use serde::Deserialize;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

const MAX_PROGRAM_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MESSAGE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_POLICY_BYTES: u64 = 65_536;

mod adapter_probe;
mod adapter_session;
mod authorization;
mod journal;
#[cfg(all(test, unix))]
mod tests;
pub use adapter_probe::AdapterProbeOutcome;
pub use adapter_session::{AdapterCompileOutcome, AdapterInspectOutcome, AdapterObserveOutcome};
pub use authorization::ProgramAuthorization;
pub use journal::LocalProgramJournal;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProgramRole {
    Writer,
    Adapter,
}

impl ProgramRole {
    fn launch_action(self) -> AuthorizationAction {
        match self {
            Self::Writer => AuthorizationAction::CompileWriter,
            Self::Adapter => AuthorizationAction::Dispatch,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    program: wire::execution::TrustedProgram,
    binary: wire::BlobRef,
    role: ProgramRole,
    input_limit: wire::UInt64Decimal,
    output_limit: wire::UInt64Decimal,
}

pub struct RegisteredProgram {
    root: ManagedDirectory,
    bytes: Vec<u8>,
    executable: [u8; 32],
    length: u64,
    io: ProgramLimits,
    program: TrustedProgram,
    role: ProgramRole,
}

#[derive(Clone, Copy)]
struct ProgramLimits {
    input: u64,
    output: u64,
}

/// The journal acquires the original launch once before the native spawn
/// boundary. An existing or uncertain reservation never grants a fresh launch.
pub trait ProgramJournal: Sync {
    fn claim<'a>(
        &'a self,
        operation: &'a OperationId,
        program: &'a TrustedProgram,
        input: &'a wire::Digest,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<LaunchClaim, PortError>>;
}

pub enum LaunchClaim {
    First,
    Original,
}

pub struct ProgramLaunch<'a> {
    pub call: &'a CallContext,
    pub operation: &'a OperationId,
    pub actor: &'a ActorScope,
    pub authorization: &'a dyn AuthorizationPort,
    pub auth: &'a AuthHandle,
    pub journal: &'a dyn ProgramJournal,
    /// Materialized by the caller from the authorized retained source snapshot.
    pub working_directory: Directory,
    pub message: &'a [u8],
}

#[derive(Clone, Copy)]
struct ProgramPermit<'a> {
    call: &'a CallContext,
    operation: &'a OperationId,
    actor: &'a ActorScope,
    authorization: &'a dyn AuthorizationPort,
    auth: &'a AuthHandle,
}

impl<'a> ProgramLaunch<'a> {
    fn permit(&self) -> ProgramPermit<'a> {
        ProgramPermit {
            call: self.call,
            operation: self.operation,
            actor: self.actor,
            authorization: self.authorization,
            auth: self.auth,
        }
    }
}

pub enum ProgramOutcome {
    Exited {
        status: WaitResult,
        stdout: Vec<u8>,
        stderr_bytes: u64,
        observation: ProcessObservation,
    },
    Rejected {
        error: PortError,
    },
    /// The original operation remains the recovery identity across lost spawn,
    /// bounded output failure and deadline. Native bytes are deliberately private.
    Unknown {
        operation: OperationId,
        code: ErrorCode,
    },
}

impl RegisteredProgram {
    pub fn load(
        state: &ManagedDirectory,
        program: &TrustedProgram,
        role: ProgramRole,
        call: &CallContext,
    ) -> Result<Self, ErrorCode> {
        let executable = wire::semantic_json::artifact_ref(&program.executable)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        let key = wire::codec::canonical_json(
            "migra/program-registration-path/1/jcs-rfc8785-v1",
            &serde_json::json!({ "program": executable }),
        )
        .map_err(|_| ErrorCode::IntegrityFailed)?
        .digest;
        let ctx = context(call, call.correlation_id.as_str(), MAX_POLICY_BYTES, 0);
        let root = state
            .open_private_child("trusted-programs", RootMode::ExistingReadOnly, &ctx)
            .map_err(platform)?
            .open_private_child(&key.0[7..], RootMode::ExistingReadOnly, &ctx)
            .map_err(platform)?;
        let bytes = policy(&root, ctx)?;
        let registration: Registration = serde_json::from_value(
            wire::codec::parse_json(
                &bytes,
                &wire::commands::CodecLimits {
                    max_bytes: wire::UInt64Decimal(MAX_POLICY_BYTES.to_string()),
                    max_depth: 16,
                    max_items: wire::UInt64Decimal("2048".into()),
                },
            )
            .map_err(|_| ErrorCode::IntegrityFailed)?,
        )
        .map_err(|_| ErrorCode::IntegrityFailed)?;
        if registration.role != role || !matches_program(&registration.program, program)? {
            return Err(ErrorCode::Denied);
        }
        let fixed_policy = policy_reference(&registration)?;
        if fixed_policy != registration.program.policy {
            return Err(ErrorCode::IntegrityFailed);
        }
        let blob =
            wire::raw_core::blob(&registration.binary).map_err(|_| ErrorCode::IntegrityFailed)?;
        let length = blob.byte_length;
        if length == 0 || length > MAX_PROGRAM_BYTES {
            return Err(ErrorCode::BudgetExceeded);
        }
        let input = limit(&registration.input_limit)?;
        let output = limit(&registration.output_limit)?;
        Ok(Self {
            root,
            bytes,
            executable: *blob.digest.bytes(),
            length,
            io: ProgramLimits { input, output },
            program: program.clone(),
            role,
        })
    }

    pub async fn launch(
        &self,
        request: ProgramLaunch<'_>,
        error: &(impl Fn(ErrorCode, &CallContext) -> PortError + Sync),
    ) -> ProgramOutcome {
        match self.prepare(&request, request.message, error).await {
            Ok((LaunchClaim::First, executable)) => {
                let ctx = context(
                    request.call,
                    request.operation.as_str(),
                    self.io.output + 1,
                    self.io.input.max(MAX_POLICY_BYTES),
                );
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
                    ctx,
                };
                match process::spawn_with_input(launch, request.message) {
                    SpawnResult::Spawned { child, observation } => collect(
                        child,
                        observation,
                        request.operation,
                        request.call,
                        self.io.output,
                    ),
                    SpawnResult::Rejected { error: native } => ProgramOutcome::Rejected {
                        error: error(platform(native), request.call),
                    },
                    SpawnResult::Unknown { .. } => {
                        unknown(request.operation, ErrorCode::Unavailable)
                    }
                }
            }
            Ok((LaunchClaim::Original, _)) => unknown(request.operation, ErrorCode::Conflict),
            Err(error) if error.retry == migra_core::Retry::ReconcileFirst => {
                unknown(request.operation, error.code)
            }
            Err(error) => ProgramOutcome::Rejected { error },
        }
    }

    pub fn admit_adapter_package(
        state: &ManagedDirectory,
        package: &wire::execution::StdioAdapterPackage,
        call: &CallContext,
    ) -> Result<Self, ErrorCode> {
        let program = wire::raw_core::trusted_program(&package.program)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        let native = Self::load(state, &program, ProgramRole::Adapter, call)?;
        let blob = wire::raw_core::blob(&package.binary).map_err(|_| ErrorCode::IntegrityFailed)?;
        if blob.byte_length != native.length || blob.digest.bytes() != &native.executable {
            return Err(ErrorCode::Denied);
        }
        native.seal_image(call, call.correlation_id.as_str())?;
        Ok(native)
    }

    fn seal_image(
        &self,
        call: &CallContext,
        operation: &str,
    ) -> Result<local::executable::SealedExecutable, ErrorCode> {
        let ctx = context(call, operation, self.length, self.length);
        let dir = self
            .root
            .open_directory(relative("image"), &ctx)
            .map_err(platform)?;
        let filename = if cfg!(windows) {
            "program.exe"
        } else {
            "program"
        };
        dir.seal_executable(ExecutableOpen {
            relative: relative(filename),
            expected_sha256: self.executable,
            expected_length: self.length,
            ctx,
        })
        .map_err(platform)
    }

    async fn prepare(
        &self,
        request: &ProgramLaunch<'_>,
        input: &[u8],
        error: &(impl Fn(ErrorCode, &CallContext) -> PortError + Sync),
    ) -> Result<(LaunchClaim, local::executable::SealedExecutable), PortError> {
        let fail = |code| error(code, request.call);
        if input.len() as u64 > self.io.input || request.call.deadline.is_none() {
            return Err(fail(ErrorCode::BudgetExceeded));
        }
        self.authorize(request.permit(), error).await?;
        let executable = self
            .seal_image(request.call, request.operation.as_str())
            .map_err(fail)?;
        let claim = request
            .journal
            .claim(
                request.operation,
                &self.program,
                &wire::codec::sha256(input),
                request.call,
            )
            .await?;
        if matches!(claim, LaunchClaim::First) {
            self.authorize(request.permit(), error).await?;
        }
        Ok((claim, executable))
    }

    async fn authorize(
        &self,
        request: ProgramPermit<'_>,
        issue: &(impl Fn(ErrorCode, &CallContext) -> PortError + Sync),
    ) -> Result<(), PortError> {
        let fail = |code| issue(code, request.call);
        let ctx = || {
            context(
                request.call,
                request.operation.as_str(),
                MAX_POLICY_BYTES,
                0,
            )
        };
        if policy(&self.root, ctx()).map_err(fail)? != self.bytes {
            return Err(fail(ErrorCode::Conflict));
        }
        let action = self.role.launch_action();
        let scope = AuthorizationScope::Program {
            program: self.program.clone(),
        };
        let decision = request
            .authorization
            .revalidate(AuthorizationRecheck {
                ctx: request.call,
                handle: request.auth,
                scope: scope.clone(),
                actions: vec![action],
            })
            .await?;
        match decision {
            AuthorizationDecision::Allowed {
                snapshot, verdict, ..
            } if &snapshot.actor == request.actor
                && snapshot.scope == scope
                && verdict.scope == scope
                && verdict.actions == [action] =>
            {
                Ok(())
            }
            AuthorizationDecision::Denied {
                verdict: DeniedVerdict::Unknown { .. },
                ..
            } => Err(fail(ErrorCode::Unavailable)),
            _ => Err(fail(ErrorCode::Denied)),
        }
    }
}

fn policy_reference(registration: &Registration) -> Result<wire::ArtifactRef, ErrorCode> {
    let role = match registration.role {
        ProgramRole::Writer => "writer",
        ProgramRole::Adapter => "adapter",
    };
    let bytes = wire::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &serde_json::json!({
        "kind": "migra.native_program_policy", "role": role, "binary": registration.binary,
        "input_limit": registration.input_limit, "output_limit": registration.output_limit,
        "executable": registration.program.executable, "runtime": registration.program.runtime,
        "cwd_snapshot": registration.program.cwd_snapshot, "arguments": registration.program.arguments,
        "environment_names": registration.program.environment_names, "public_environment": registration.program.public_environment,
    })).map_err(|_| ErrorCode::IntegrityFailed)?;
    Ok(wire::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: bytes.digest,
        byte_length: wire::UInt64Decimal(bytes.bytes.len().to_string()),
    })
}

fn matches_program(
    wire: &wire::execution::TrustedProgram,
    core: &TrustedProgram,
) -> Result<bool, ErrorCode> {
    let artifact =
        |value| wire::semantic_json::artifact_ref(value).map_err(|_| ErrorCode::IntegrityFailed);
    let names = core.environment_names.iter().collect::<BTreeSet<_>>();
    Ok(wire.executable == artifact(&core.executable)?
        && wire.runtime == artifact(&core.runtime)?
        && wire.policy == artifact(&core.policy)?
        && wire.cwd_snapshot == artifact(&core.cwd_snapshot)?
        && wire.arguments == core.arguments
        && wire
            .environment_names
            .iter()
            .map(|name| name.0.as_str())
            .eq(core.environment_names.iter().map(String::as_str))
        && names.len() == core.environment_names.len()
        && names.iter().all(|name| {
            !name.is_empty()
                && !name.contains(['=', '\0'])
                && !name.starts_with("LD_")
                && *name != "GLIBC_TUNABLES"
        })
        && core
            .public_environment
            .keys()
            .all(|name| names.contains(name))
        && wire
            .public_environment
            .iter()
            .map(|(name, value)| (name.0.as_str(), value.0.as_str()))
            .eq(core
                .public_environment
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))))
}

fn limit(value: &wire::UInt64Decimal) -> Result<u64, ErrorCode> {
    value
        .0
        .parse::<u64>()
        .ok()
        .filter(|size| (1..=MAX_MESSAGE_BYTES).contains(size))
        .filter(|size| size.to_string() == value.0)
        .ok_or(ErrorCode::BudgetExceeded)
}

fn policy(root: &ManagedDirectory, ctx: PlatformContext) -> Result<Vec<u8>, ErrorCode> {
    read_private(root, "policy.json", ctx)
}

fn read_private(
    root: &ManagedDirectory,
    name: &str,
    ctx: PlatformContext,
) -> Result<Vec<u8>, ErrorCode> {
    let mut file = root
        .private_input(ReadOpen {
            relative: relative(name),
            expected_identity: None,
            max_bytes: MAX_POLICY_BYTES,
            ctx,
        })
        .map_err(platform)?;
    let mut bytes = vec![0; file.byte_length() as usize];
    let mut offset = 0;
    while offset < bytes.len() {
        let count = file.read_into(&mut bytes[offset..]).map_err(platform)?;
        if count == 0 {
            return Err(ErrorCode::IntegrityFailed);
        }
        offset += count;
    }
    file.finish().map_err(platform)?;
    Ok(bytes)
}

fn relative(name: &str) -> RelativePath {
    RelativePath {
        segments: vec![native_path(name.as_ref())],
    }
}

fn context(call: &CallContext, operation: &str, read: u64, write: u64) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(operation.as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|end| {
            local::monotonic_ns().saturating_add(
                end.saturating_duration_since(Instant::now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
            )
        }),
        max_read_bytes: read,
        max_write_bytes: write,
        max_entries: 256,
        max_processes: 1,
    }
}

fn platform(failure: PlatformError) -> ErrorCode {
    match failure.code {
        PlatformErrorCode::InvalidPath => ErrorCode::InvalidInput,
        PlatformErrorCode::Missing => ErrorCode::NotFound,
        PlatformErrorCode::PermissionDenied => ErrorCode::Denied,
        PlatformErrorCode::IdentityChanged | PlatformErrorCode::AlreadyExists => {
            ErrorCode::Conflict
        }
        PlatformErrorCode::Unsupported => ErrorCode::Unsupported,
        PlatformErrorCode::BudgetExceeded => ErrorCode::BudgetExceeded,
        PlatformErrorCode::Corrupt => ErrorCode::IntegrityFailed,
        _ => ErrorCode::Unavailable,
    }
}

fn unknown(operation: &OperationId, code: ErrorCode) -> ProgramOutcome {
    ProgramOutcome::Unknown {
        operation: operation.clone(),
        code,
    }
}

fn collect(
    mut child: Child,
    observation: ProcessObservation,
    operation: &OperationId,
    call: &CallContext,
    limit: u64,
) -> ProgramOutcome {
    let ctx = context(call, operation.as_str(), limit + 1, 0);
    let result = (|| {
        let mut stdout = Some(child.take_pipe(PipeName::Stdout, &ctx).map_err(platform)?);
        let mut stderr = Some(child.take_pipe(PipeName::Stderr, &ctx).map_err(platform)?);
        let mut bytes = Vec::new();
        let mut stderr_bytes = 0;
        loop {
            let mut activity = false;
            let total = bytes.len() as u64 + stderr_bytes;
            if let Some(chunk) = drain(&mut stdout, total, limit, &ctx)? {
                activity = true;
                bytes.extend_from_slice(&chunk.bytes);
            }
            let total = bytes.len() as u64 + stderr_bytes;
            if let Some(chunk) = drain(&mut stderr, total, limit, &ctx)? {
                activity = true;
                stderr_bytes += chunk.bytes.len() as u64;
            }
            let state = child.observe(&ctx).map_err(platform)?;
            if state == WaitResult::Unknown {
                return Err(ErrorCode::Unavailable);
            }
            if matches!(
                state,
                WaitResult::Exited { .. } | WaitResult::Signaled { .. }
            ) && stdout.is_none()
                && stderr.is_none()
            {
                return Ok(ProgramOutcome::Exited {
                    status: state,
                    stdout: bytes,
                    stderr_bytes,
                    observation,
                });
            }
            if !activity {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    })();
    match result {
        Ok(outcome) => outcome,
        Err(code) => {
            let cleanup = || PlatformContext {
                deadline_monotonic_ns: Some(local::monotonic_ns().saturating_add(250_000_000)),
                ..context(call, operation.as_str(), 0, 0)
            };
            let _ = child.request_stop(StopRequest {
                kind: StopKind::Kill,
                ctx: cleanup(),
            });
            let _ = child.wait(&cleanup());
            unknown(operation, code)
        }
    }
}

fn drain(
    pipe: &mut Option<PipeReader>,
    count: u64,
    limit: u64,
    ctx: &PlatformContext,
) -> Result<Option<migra_platform::NativeChunk>, ErrorCode> {
    let Some(reader) = pipe else {
        return Ok(None);
    };
    match reader.read((limit + 1 - count).min(65_536), ctx) {
        Ok(chunk) if count + chunk.bytes.len() as u64 > limit => Err(ErrorCode::BudgetExceeded),
        Ok(chunk) => {
            if chunk.end {
                *pipe = None;
            }
            Ok(Some(chunk))
        }
        Err(error) if error.code == PlatformErrorCode::Busy => Ok(None),
        Err(error) => Err(platform(error)),
    }
}
