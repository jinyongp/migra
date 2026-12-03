use super::*;
use migra_app::execution::{AuthorizationQuery, HandleIssuer, PermitVerdict};
use migra_core::{
    Id, ResourceBudget, ScalarSemantics, StandardScalars,
    execution::{AuthorizationSnapshot, CheckResult, ObservationStamp},
};
use migra_platform::RootOpen;
use std::{
    fs,
    future::Future,
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
    task::{Context, Poll, Waker},
};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn id<T>(name: &str) -> Id<T> {
    StandardScalars.identity(name.into()).unwrap()
}

fn error(code: ErrorCode, _: &CallContext) -> PortError {
    PortError {
        code,
        diagnostics: vec![],
        retry: migra_core::Retry::Never,
        phase: migra_core::Phase::BeforeDispatch,
    }
}

fn poll<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture host futures resolve synchronously"),
    }
}

struct Authority {
    issuer: HandleIssuer,
    actor: ActorScope,
    program: TrustedProgram,
}
impl AuthorizationPort for Authority {
    fn snapshot<'a>(
        &'a self,
        request: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async move { Err(error(ErrorCode::Denied, request.ctx)) })
    }
    fn authorize<'a>(
        &'a self,
        request: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        Box::pin(async move { Err(error(ErrorCode::Denied, request.ctx)) })
    }
    fn revalidate<'a>(
        &'a self,
        request: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>> {
        Box::pin(async move {
            if self
                .issuer
                .authorization_payload::<()>(request.handle)
                .is_none()
                || request.scope
                    != (AuthorizationScope::Program {
                        program: self.program.clone(),
                    })
                || request.actions != [AuthorizationAction::CompileWriter]
            {
                return Err(error(ErrorCode::Denied, request.ctx));
            }
            let now = StandardScalars
                .timestamp("2026-12-04T00:00:00Z".into())
                .unwrap();
            let stamp = ObservationStamp {
                observed_at: now.clone(),
                evidence: vec![self.actor.policy.clone()],
            };
            let verdict = PermitVerdict {
                scope: request.scope.clone(),
                actions: request.actions.clone(),
            };
            Ok(AuthorizationDecision::Allowed {
                handle: self.issuer.issue_authorization(()),
                snapshot: Box::new(AuthorizationSnapshot {
                    actor: self.actor.clone(),
                    scope: request.scope,
                    actions: request.actions,
                    rules: vec![],
                    trust: CheckResult::Satisfied {
                        stamp: stamp.clone(),
                    },
                    revocation: CheckResult::Satisfied {
                        stamp: stamp.clone(),
                    },
                    revocation_revision: self.actor.policy_revision.clone(),
                    evaluated_at: now,
                    source_policy: self.actor.policy.clone(),
                    stamp,
                }),
                verdict: Box::new(verdict),
            })
        })
    }
}

fn artifact(text: &str) -> wire::ArtifactRef {
    let fixed =
        wire::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &serde_json::json!(text))
            .unwrap();
    wire::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: fixed.digest,
        byte_length: wire::UInt64Decimal(fixed.bytes.len().to_string()),
    }
}

fn open(path: &Path, call: &CallContext, mode: RootMode) -> Directory {
    Directory::open(RootOpen {
        path: NativePath::Unix {
            bytes: path.as_os_str().as_bytes().to_vec(),
        },
        mode,
        ctx: context(call, call.correlation_id.as_str(), MAX_PROGRAM_BYTES, 0),
    })
    .unwrap_or_else(|_| panic!("fixture directory"))
}

#[test]
fn child_entry() {
    let Ok(literal) = std::env::var("MIGRA_PROGRAM_FIXTURE") else {
        return;
    };
    assert_eq!(literal, "$HOME; literal value");
    assert!(std::env::var_os("PATH").is_none());
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    if input == "oversized" {
        print!("{}", "x".repeat(8192));
    } else {
        print!("received:{input}");
        eprint!("private fixture stderr");
    }
}

#[test]
fn runs_exact_input_once_with_bounded_output_and_current_authorization() {
    let fixture = Fixture(std::env::temp_dir().join(format!(
        "migra-program-{}-{}",
        std::process::id(),
        unix::monotonic_ns()
    )));
    let private_dir = |path: &Path| fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    private_dir(&fixture.0);
    let child_exe = fs::read(std::env::current_exe().unwrap()).unwrap();
    let binary = wire::BlobRef {
        digest: wire::codec::sha256(&child_exe),
        byte_length: wire::UInt64Decimal(child_exe.len().to_string()),
    };
    let executable = artifact("native fixture program");
    let mut document = serde_json::json!({
        "program": { "executable": executable, "runtime": artifact("fixture runtime"), "cwd_snapshot": artifact("fixture cwd"),
            "arguments":["--exact","trusted_program::tests::child_entry","--nocapture"],
            "environment_names":["MIGRA_PROGRAM_FIXTURE"], "public_environment":{"MIGRA_PROGRAM_FIXTURE":"$HOME; literal value"},
            "policy": artifact("placeholder policy") },
        "binary": binary, "role":"writer", "input_limit":"2048", "output_limit":"2048",
    });
    let fixed = policy_reference(&serde_json::from_value(document.clone()).unwrap()).unwrap();
    document["program"]["policy"] = serde_json::to_value(&fixed).unwrap();
    let registration: Registration = serde_json::from_value(document.clone()).unwrap();
    let wire = registration.program;
    let program = TrustedProgram {
        executable: wire::raw_core::artifact(&wire.executable).unwrap(),
        runtime: wire::raw_core::artifact(&wire.runtime).unwrap(),
        arguments: wire.arguments,
        cwd_snapshot: wire::raw_core::artifact(&wire.cwd_snapshot).unwrap(),
        environment_names: wire
            .environment_names
            .into_iter()
            .map(|name| name.0)
            .collect(),
        public_environment: wire
            .public_environment
            .into_iter()
            .map(|(name, value)| (name.0, value.0))
            .collect(),
        policy: wire::raw_core::artifact(&fixed).unwrap(),
    };
    let key = wire::codec::canonical_json(
        "migra/program-registration-path/1/jcs-rfc8785-v1",
        &serde_json::json!({ "program": executable }),
    )
    .unwrap()
    .digest;
    let registrations = fixture.0.join("trusted-programs");
    private_dir(&registrations);
    let registered = registrations.join(&key.0[7..]);
    private_dir(&registered);
    let image = registered.join("image");
    private_dir(&image);
    let program_file = image.join("program");
    fs::write(&program_file, &child_exe).unwrap();
    let policy = registered.join("policy.json");
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&policy)
        .unwrap();
    fs::write(&policy, serde_json::to_vec(&document).unwrap()).unwrap();
    let call = CallContext {
        correlation_id: id("program-fixture"),
        deadline: Some(Instant::now() + Duration::from_secs(20)),
        budget: ResourceBudget {
            limits: Default::default(),
        },
    };
    let state = ManagedDirectory::admit(
        open(&fixture.0, &call, RootMode::ExistingReadWrite),
        &context(&call, "admit-fixture", MAX_POLICY_BYTES, 0),
    )
    .unwrap_or_else(|_| panic!("private fixture state"));
    let host = Arc::new(
        RegisteredProgram::load(&state, &program, ProgramRole::Writer, &call)
            .unwrap_or_else(|code| panic!("{code:?}")),
    );
    let authority = Authority {
        issuer: HandleIssuer::create(),
        actor: ActorScope {
            actor: id("fixture-actor"),
            principal: id("fixture-principal"),
            issuer: id("fixture-issuer"),
            audience: "fixture-audience".into(),
            policy: program.policy.clone(),
            policy_revision: StandardScalars.revision("fixture-1".into()).unwrap(),
        },
        program: program.clone(),
    };
    let permit = authority.issuer.issue_authorization(());
    let denied = HandleIssuer::create().issue_authorization(());
    let state = Arc::new(state);
    let launch = |auth: &AuthHandle, operation: &str, message: &[u8]| {
        let operation = id(operation);
        let journal = LocalProgramJournal::new(Arc::clone(&state), error);
        poll(host.launch(
            ProgramLaunch {
                call: &call,
                operation: &operation,
                actor: &authority.actor,
                authorization: &authority,
                auth,
                journal: &journal,
                working_directory: open(&fixture.0, &call, RootMode::ExistingReadOnly),
                message,
            },
            &error,
        ))
    };
    assert!(
        matches!(launch(&denied, "fixture-launch", b"original"), ProgramOutcome::Rejected {error} if error.code == ErrorCode::Denied)
    );
    assert!(!fixture.0.join("program-attempts").exists());
    let (stdout, stderr_bytes) = match launch(&permit, "fixture-launch", b"original") {
        ProgramOutcome::Exited {
            status: WaitResult::Exited { code: 0 },
            stdout,
            stderr_bytes,
            ..
        } => (stdout, stderr_bytes),
        ProgramOutcome::Exited { status, .. } => panic!("pinned process exit: {status:?}"),
        ProgramOutcome::Rejected { error } => panic!("pinned launch rejected: {:?}", error.code),
        ProgramOutcome::Unknown { code, .. } => panic!("pinned launch unresolved: {code:?}"),
    };
    assert!(
        String::from_utf8(stdout)
            .unwrap()
            .contains("received:original")
    );
    assert_eq!(stderr_bytes, "private fixture stderr".len() as u64);
    assert!(matches!(
        launch(&permit, "fixture-launch", b"original"),
        ProgramOutcome::Unknown {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    assert!(matches!(
        launch(&permit, "fixture-overflow", b"oversized"),
        ProgramOutcome::Unknown {
            code: ErrorCode::BudgetExceeded,
            ..
        }
    ));
    let base = Arc::new(
        crate::local_authorization::LocalAuthorizationSource::new(
            crate::local_authorization::LocalAuthorizationRegistration {
                scope: AuthorizationScope::Project {
                    project_id: id("fixture-project"),
                },
                root: state.clone(),
                management: vec![],
                max_observations: 8,
                max_path_segments: 128,
            },
            call.clone(),
            |_, ctx| error(ErrorCode::Denied, ctx),
        )
        .unwrap_or_else(|_| panic!("native subject source")),
    );
    let writer_source = Arc::new(
        ProgramAuthorization::writer(base, host.clone(), call.clone(), error)
            .unwrap_or_else(|cause| panic!("{cause:?}")),
    );
    let writer_policy = crate::authorization::PolicyAuthorization::new(
        writer_source,
        migra_core::AuthorizationLimits {
            max_rules: 4,
            max_actions: 2,
            max_evidence: 8,
        },
        |fault: crate::authorization::AuthorizationFault, ctx: &CallContext| error(fault.code, ctx),
    );
    let identity = poll(writer_policy.authenticate_current(&call))
        .unwrap_or_else(|_| panic!("native subject"));
    let scope = AuthorizationScope::Program {
        program: program.clone(),
    };
    assert!(matches!(
        poll(writer_policy.authorize(AuthorizationQuery {
            ctx: &call,
            identity: &identity,
            scope: scope.clone(),
            actions: vec![AuthorizationAction::Dispatch],
        })),
        Ok(AuthorizationDecision::Denied { .. }),
    ));
    let Ok(AuthorizationDecision::Allowed {
        handle, snapshot, ..
    }) = poll(writer_policy.authorize(AuthorizationQuery {
        ctx: &call,
        identity: &identity,
        scope,
        actions: vec![AuthorizationAction::CompileWriter],
    }))
    else {
        panic!("registered owner writer permission");
    };
    let journal = LocalProgramJournal::new(state.clone(), error);
    let native_launch = id("owner-authorized-writer");
    assert!(matches!(
        poll(host.launch(
            ProgramLaunch {
                call: &call,
                operation: &native_launch,
                actor: &snapshot.actor,
                authorization: &writer_policy,
                auth: &handle,
                journal: &journal,
                working_directory: open(&fixture.0, &call, RootMode::ExistingReadOnly),
                message: b"owner-authorized",
            },
            &error
        )),
        ProgramOutcome::Exited {
            status: WaitResult::Exited { code: 0 },
            ..
        },
    ));
    fs::write(program_file, b"replacement").unwrap();
    assert!(
        matches!(launch(&permit, "fixture-substitution", b"original"), ProgramOutcome::Rejected {error} if error.code == ErrorCode::Conflict)
    );
    document["binary"]["digest"] = serde_json::json!(wire::codec::sha256(b"different"));
    fs::write(policy, serde_json::to_vec(&document).unwrap()).unwrap();
    assert!(matches!(
        RegisteredProgram::load(&state, &program, ProgramRole::Writer, &call),
        Err(ErrorCode::IntegrityFailed)
    ));
}
