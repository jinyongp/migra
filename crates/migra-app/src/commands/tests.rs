use super::*;
use crate::execution::{ActorScope, HandleIssuer};
use migra_contracts::{
    OpaqueId,
    cli::{EnvCreateInput, binding::EnvCreate},
};
use migra_core::{self as core, ScalarSemantics, StandardScalars};
use std::{
    future::Future,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};
struct Handler {
    calls: AtomicUsize,
}
impl CommandUseCase<EnvCreate> for Handler {
    fn execute<'a>(
        &'a self,
        context: CommandEntryContext,
        input: EnvCreateInput,
    ) -> PortFuture<'a, UseCaseResult<<EnvCreate as CommandContract>::Data>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(context.request_id.unwrap().as_str(), "request-original");
        assert_eq!(
            context.use_case.call.correlation_id.as_str(),
            "invocation-original"
        );
        assert_eq!(input.name, "검증/아무 환경 🌍");
        Box::pin(async {
            use migra_contracts::*;
            UseCaseResult::assess(
                &classifier::AssessmentEngine::builtin().unwrap(),
                TypedFailureFacts {
                    contract: CompletionContract::Mutation,
                    completion: CompletionFact::Unknown,
                    dispatch: DispatchStage::MayHaveSent,
                    effect: EffectStatus::Unknown,
                    effect_resolution: EffectResolution::Unresolved,
                    condition: ConditionStatus::NotChecked,
                    output: OutputKnowledge::Unknown,
                    required_effect: true,
                    required_condition: false,
                    required_completion: false,
                    same_request_verified: false,
                    reporting_failed: false,
                    failures: vec![],
                    queried_subject_effect: None,
                },
                None,
                vec![],
                vec![],
            )
            .unwrap()
        })
    }
}
fn context(issuer: &HandleIssuer) -> CommandEntryContext {
    let policy = core::ArtifactRef {
        kind: StandardScalars.name("fixture.policy".into()).unwrap(),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                StandardScalars.name("fixture/policy/1".into()).unwrap(),
                core::DigestAlgorithm::Sha256,
                [0; 32],
            )
            .unwrap(),
        byte_length: 0,
    };
    CommandEntryContext {
        use_case: UseCaseContext {
            call: CallContext {
                correlation_id: StandardScalars
                    .identity("invocation-original".into())
                    .unwrap(),
                deadline: None,
                budget: core::ResourceBudget {
                    limits: Default::default(),
                },
            },
            auth: issuer.issue_authorization(()),
            actor: ActorScope {
                actor: StandardScalars.identity("actor".into()).unwrap(),
                principal: StandardScalars.identity("principal".into()).unwrap(),
                issuer: StandardScalars.identity("issuer".into()).unwrap(),
                audience: "fixture".into(),
                policy,
                policy_revision: StandardScalars.revision("policy-original".into()).unwrap(),
            },
        },
        request_id: Some(StandardScalars.identity("request-original".into()).unwrap()),
    }
}
fn request() -> CliRequest<EnvCreateInput> {
    CliRequest {
        api_version: 1,
        command: vec!["env".into(), "create".into()],
        request_id: Some(OpaqueId("request-original".into())),
        body: EnvCreateInput {
            name: "검증/아무 환경 🌍".into(),
        },
    }
}
fn ready<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("this fixture contains no asynchronous I/O"),
    }
}
#[test]
fn foreign_api_command_or_request_context_never_reaches_the_registered_handler() {
    let issuer = HandleIssuer::create();
    let handler = Handler {
        calls: AtomicUsize::new(0),
    };
    let errors = Mutex::new(vec![]);
    let publish = |error: CodecFailure, _: &CommandEntryContext| {
        errors.lock().unwrap().push((error.code, error.field));
        PortError {
            code: core::ErrorCode::InvalidInput,
            diagnostics: vec![],
            retry: core::Retry::AfterInput,
            phase: core::Phase::BeforeDispatch,
        }
    };
    for field in 0..5 {
        let mut request = request();
        let mut context = context(&issuer);
        match field {
            0 => request.api_version = 2,
            1 => request.command = vec!["env".into(), "remove".into()],
            2 => request.request_id = Some(OpaqueId("other-request".into())),
            3 => request.request_id = None,
            _ => context.request_id = None,
        }
        let result = ready(execute_registered::<EnvCreate, _, _>(
            &handler, context, request, &publish,
        ));
        assert_eq!(result.err().unwrap().code, core::ErrorCode::InvalidInput);
    }
    assert_eq!(handler.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        *errors.lock().unwrap(),
        vec![
            (
                CodecErrorCode::UnsupportedContract,
                Some("/api_version".into())
            ),
            (CodecErrorCode::InvalidValue, Some("/command".into())),
            (CodecErrorCode::InvalidValue, Some("/request_id".into())),
            (CodecErrorCode::MissingField, Some("/request_id".into())),
            (CodecErrorCode::InvalidValue, Some("/request_id".into())),
        ]
    );
}
#[test]
fn a_valid_context_invokes_once_and_preserves_unresolved_effect_knowledge_without_retry() {
    let issuer = HandleIssuer::create();
    let handler = Handler {
        calls: AtomicUsize::new(0),
    };
    let result = ready(execute_registered::<EnvCreate, _, _>(
        &handler,
        context(&issuer),
        request(),
        &|_, _| panic!("unexpected header failure"),
    ));
    let result = result.unwrap();
    assert_eq!(result.assessment().assessment.code, 6);
    assert_eq!(
        result.assessment().retry,
        migra_contracts::Retry::ReconcileFirst
    );
    assert_eq!(
        result.effect_status(),
        migra_contracts::EffectStatus::Unknown
    );
    assert_eq!(
        result.facts().dispatch,
        migra_contracts::DispatchStage::MayHaveSent
    );
    assert_eq!(handler.calls.load(Ordering::SeqCst), 1);
}
