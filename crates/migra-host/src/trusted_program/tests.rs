use super::*;
use migra_app::execution::{AuthorizationQuery, HandleIssuer, PermitVerdict};
use migra_core::{
    Id, ResourceBudget, ScalarSemantics, StandardScalars,
    execution::{AuthorizationSnapshot, CheckResult, ObservationStamp},
};
use migra_platform::NativePath;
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
    action: AuthorizationAction,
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
                || request.actions.as_slice() != std::slice::from_ref(&self.action)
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

fn owner_source(
    state: &Arc<ManagedDirectory>,
    call: &CallContext,
) -> Arc<impl crate::authorization::AuthorizationSource> {
    Arc::new(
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
    )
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
        local::monotonic_ns()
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
        action: AuthorizationAction::CompileWriter,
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
    let writer_source = Arc::new(
        ProgramAuthorization::writer(
            owner_source(&state, &call),
            host.clone(),
            call.clone(),
            error,
        )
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

#[test]
fn pinned_native_adapter_negotiates_only_its_registered_read_role() {
    check_pinned_adapter(false);
}

#[test]
fn negotiated_native_adapter_observes_exact_attempt_on_the_same_child() {
    check_pinned_adapter(true);
}

fn check_pinned_adapter(conversation: bool) {
    use serde_json::json;
    use wire::{
        commands::{CodecError, CodecLimits},
        protocol::ProtocolCodec,
        registry::BuiltinRegistry,
    };
    let fixture = Fixture(std::env::temp_dir().join(format!(
        "migra-adapter-probe-{}-{}",
        std::process::id(),
        local::monotonic_ns(),
    )));
    let private = |path: &Path| fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    private(&fixture.0);
    let runtime = artifact("pinned adapter runtime");
    let executable = artifact("pinned adapter executable");
    let key = json!({"namespace":"fixture.adapter","name":"observe","semantic_revision":1});
    let descriptor = json!({
        "adapter_id":"fixture.adapter", "provider_id":"fixture", "package":runtime, "roles":["inspect","execute"],
        "operations":[{"key":key,"payload_schema":{"id":"migra.fixture","revision":1,"digest":runtime.digest},
            "roles":["inspect"],"supports_atomic_group":false,"supports_batch_chunk":false,"supports_state_satisfaction":false}],
        "profiles":[{"profile_id":"fixture-read","runtime_manifest":runtime,"operations":[key],"capabilities":[],"requirements":runtime}],
    });
    let canonical =
        wire::codec::canonical_json("migra/adapter/1/jcs-rfc8785-v1", &descriptor).unwrap();
    let reference = wire::ArtifactRef {
        kind: "migra.adapter".into(),
        format_revision: 1,
        digest: canonical.digest,
        byte_length: wire::UInt64Decimal(canonical.bytes.len().to_string()),
    };
    let registry = BuiltinRegistry::load(|failure: wire::codec::CodecFailure| CodecError {
        code: failure.code,
        diagnostics: vec![],
    })
    .unwrap();
    let descriptor = ProtocolCodec::new(&registry)
        .freeze_artifact(
            &reference,
            &canonical.bytes,
            CodecLimits {
                max_bytes: wire::UInt64Decimal("65536".into()),
                max_depth: 32,
                max_items: wire::UInt64Decimal("4096".into()),
            },
        )
        .unwrap();
    let profile = json!({"adapter_id":"fixture.adapter","descriptor":reference,"profile_id":"fixture-read","runtime_manifest":runtime});
    let mut initialize = json!({
        "jsonrpc":"2.0","id":"probe:wired","method":"migra.initialize",
        "params":{"protocol_major":1,"protocol_minor":0,"role":"inspect","descriptor":reference,
            "profile":profile,"request_context":"adapter-probe-fixture"},
    });
    let reply = json!({"jsonrpc":"2.0","id":"probe:wired","result":{
        "protocol_major":1,"protocol_minor":0,"descriptor":reference,"profile":profile,
        "supported_operations":[key],"evidence":[],
    }});
    let attempt = json!({
        "run_id":"run-fixture","activation_id":"act-fixture","effect_id":"effect-fixture",
        "attempt_id":"attempt-fixture","session_generation":"session-fixture",
    });
    let observe: wire::execution::ObserveRpcRequest = serde_json::from_value(json!({
        "jsonrpc":"2.0","id":"observe:fixture","method":"migra.observe",
        "params":{"attempt":attempt,"expected_authority_revision":"revision-1","requested":[]},
    }))
    .unwrap();
    let observed = json!({
        "jsonrpc":"2.0","id":"observe:fixture","result":{"observation":{
            "attempt":attempt,"effect":{"kind":"not_started","evidence":[]},"changes":"none",
            "output":{"kind":"not_required"},"guard":{"kind":"unknown","evidence":[]},
            "coverage":{"requested":[],"checked":[],"excluded":[],"unsupported":[]},
            "stamp":{"observed_at":"2026-11-01T00:00:00Z","evidence":[]},"diagnostics":[],
        }},
    });
    let (image, arguments) = if conversation {
        // The fixture replies to initialize and waits for the matching next frame.
        // The owner pins the interpreter bytes and every argument.
        (
            fs::read("/bin/sh").unwrap(),
            json!([
                "-c",
                r#"IFS= read -r first || exit 10
                printf '%s\n' "$1"
                IFS= read -r second || exit 11
                test "$second" = "$2" || exit 12
                printf '%s\n' "$3""#,
                "migra-observe-fixture",
                reply.to_string(),
                serde_json::to_string(&observe).unwrap(),
                observed.to_string()
            ]),
        )
    } else {
        (
            fs::read("/usr/bin/printf").unwrap(),
            json!(["%s\n", reply.to_string()]),
        )
    };
    let mut document = json!({
        "program":{"executable":executable,"runtime":runtime,"cwd_snapshot":artifact("probe fixture cwd"),
            "arguments":arguments,"environment_names":[],"public_environment":{},
            "policy":artifact("unbound policy")},
        "role":"adapter","binary":{"digest":wire::codec::sha256(&image),"byte_length":image.len().to_string()},
        "input_limit":"8192","output_limit":"8192",
    });
    let fixed = policy_reference(&serde_json::from_value(document.clone()).unwrap()).unwrap();
    document["program"]["policy"] = serde_json::to_value(fixed).unwrap();
    let registered: Registration = serde_json::from_value(document.clone()).unwrap();
    let program = wire::raw_core::trusted_program(&registered.program).unwrap();
    let path = wire::codec::canonical_json(
        "migra/program-registration-path/1/jcs-rfc8785-v1",
        &json!({"program":executable}),
    )
    .unwrap()
    .digest;
    let programs = fixture.0.join("trusted-programs");
    private(&programs);
    let root = programs.join(&path.0[7..]);
    private(&root);
    let bin = root.join("image");
    private(&bin);
    fs::write(bin.join("program"), image).unwrap();
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(root.join("policy.json"))
        .unwrap();
    fs::write(
        root.join("policy.json"),
        serde_json::to_vec(&document).unwrap(),
    )
    .unwrap();
    let call = CallContext {
        correlation_id: id("adapter-probe-fixture"),
        deadline: Some(Instant::now() + Duration::from_secs(10)),
        budget: ResourceBudget {
            limits: Default::default(),
        },
    };
    let state = Arc::new(
        ManagedDirectory::admit(
            open(&fixture.0, &call, RootMode::ExistingReadWrite),
            &context(&call, "adapter-fixture", MAX_POLICY_BYTES, 0),
        )
        .unwrap_or_else(|_| panic!("admit adapter fixture")),
    );
    let host = Arc::new(
        RegisteredProgram::load(&state, &program, ProgramRole::Adapter, &call)
            .unwrap_or_else(|code| panic!("load adapter: {code:?}")),
    );
    let source = ProgramAuthorization::adapter(
        owner_source(&state, &call),
        host.clone(),
        call.clone(),
        error,
    )
    .unwrap_or_else(|code| panic!("adapter's owner source: {code:?}"));
    let authority = crate::authorization::PolicyAuthorization::new(
        Arc::new(source),
        migra_core::AuthorizationLimits {
            max_rules: 4,
            max_actions: 2,
            max_evidence: 8,
        },
        |fault: crate::authorization::AuthorizationFault, ctx: &CallContext| error(fault.code, ctx),
    );
    let identity =
        poll(authority.authenticate_current(&call)).unwrap_or_else(|_| panic!("native subject"));
    let scope = AuthorizationScope::Program { program };
    for action in [
        AuthorizationAction::CompileWriter,
        AuthorizationAction::Observe,
    ] {
        assert!(matches!(
            poll(authority.authorize(AuthorizationQuery {
                ctx: &call,
                identity: &identity,
                scope: scope.clone(),
                actions: vec![action],
            })),
            Ok(AuthorizationDecision::Denied { .. }),
        ));
    }
    let Ok(AuthorizationDecision::Allowed {
        handle, snapshot, ..
    }) = poll(authority.authorize(AuthorizationQuery {
        ctx: &call,
        identity: &identity,
        scope,
        actions: vec![AuthorizationAction::Dispatch],
    }))
    else {
        panic!("registered owner adapter permission");
    };
    if conversation {
        let run = |initialize: &serde_json::Value,
                   observe: &wire::execution::ObserveRpcRequest,
                   operation| {
            let bytes = format!("{initialize}\n");
            let journal = LocalProgramJournal::new(Arc::clone(&state), error);
            poll(host.observe_adapter(
                ProgramLaunch {
                    call: &call,
                    operation: &id(operation),
                    actor: &snapshot.actor,
                    authorization: &authority,
                    auth: &handle,
                    journal: &journal,
                    working_directory: open(&fixture.0, &call, RootMode::ExistingReadOnly),
                    message: bytes.as_bytes(),
                },
                &descriptor,
                observe,
                &error,
            ))
        };
        assert!(matches!(
            run(&initialize, &observe, "native-observe-exact"),
            AdapterObserveOutcome::Completed { response, .. } if response.attempt == observe.params.attempt
        ));
        assert!(matches!(
            run(&initialize, &observe, "native-observe-exact"),
            AdapterObserveOutcome::Unknown {
                code: ErrorCode::Conflict,
                ..
            }
        ));
        initialize["id"] = json!("unrelated");
        assert!(matches!(
            run(&initialize, &observe, "native-observe-wrong-init"),
            AdapterObserveOutcome::Unknown {
                code: ErrorCode::IntegrityFailed,
                ..
            }
        ));
        return;
    }
    let probe = |message: &serde_json::Value, operation| {
        let bytes = format!("{message}\n");
        let journal = LocalProgramJournal::new(Arc::clone(&state), error);
        poll(host.probe_adapter(
            ProgramLaunch {
                call: &call,
                operation: &id(operation),
                actor: &snapshot.actor,
                authorization: &authority,
                auth: &handle,
                journal: &journal,
                working_directory: open(&fixture.0, &call, RootMode::ExistingReadOnly),
                message: bytes.as_bytes(),
            },
            &descriptor,
            &error,
        ))
    };
    assert!(matches!(probe(&initialize, "fixture-valid-probe"),
        AdapterProbeOutcome::Negotiated { profile, process }
        if profile.profile.profile_id.0 == "fixture-read" && !process.process_identity.is_empty()
    ));
    initialize["id"] = json!("probe:wrong");
    assert!(matches!(probe(&initialize, "fixture-mismatched-probe"),
        AdapterProbeOutcome::Unknown { operation, code: ErrorCode::IntegrityFailed }
        if operation.as_str() == "fixture-mismatched-probe"
    ));
    initialize["params"]["role"] = json!("execute");
    assert!(matches!(probe(&initialize, "fixture-rejected-probe"),
        AdapterProbeOutcome::Rejected { error } if error.code == ErrorCode::Unsupported
    ));
    initialize["id"] = json!("probe:wired");
    initialize["params"]["role"] = json!("inspect");
    fs::write(root.join("policy.json"), b"{}").unwrap();
    assert!(matches!(
        probe(&initialize, "fixture-withdrawn-probe"),
        AdapterProbeOutcome::Rejected { error } if error.code == ErrorCode::Conflict
    ));
}
