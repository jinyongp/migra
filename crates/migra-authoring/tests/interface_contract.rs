use migra_app::authoring::*;
use migra_app::foundation::{PortError, PortFuture};
use migra_app::planning::*;
use migra_authoring::{
    CandidateAssembler, FormatProvider, StaticSemanticValidator, TomlFrontend, UpgradeProvider,
};
use migra_core::{Diagnostics, LoweredOperations, LoweringSnapshot, ParsedDocument};

fn send_sync<T: ?Sized + Send + Sync>() {}

#[test]
fn authoring_interfaces_are_object_safe_owned_and_synchronous() {
    send_sync::<dyn AuthoringPort>();
    send_sync::<dyn StaticWriter>();
    send_sync::<dyn TomlFrontend>();
    send_sync::<dyn StaticSemanticValidator>();
    send_sync::<dyn CandidateAssembler>();
    send_sync::<dyn FormatProvider>();
    send_sync::<dyn UpgradeProvider>();
    let _: Option<&dyn migra_app::execution::StaticWriter> =
        None::<&dyn migra_app::authoring::StaticWriter>;
    let _: fn(&dyn AuthoringPort, ParseRequest) -> Result<ParsedDocument, PortError> =
        |port, request| port.parse(request);
    let _: fn(&dyn AuthoringPort, CheckRequest) -> Result<CheckReport, PortError> =
        |port, request| port.check(request);
    let _: fn(&dyn AuthoringPort, CompileRequest) -> CompileOutcome =
        |port, request| port.compile(request);
    let _: fn(&dyn AuthoringPort, FormatRequest) -> Result<FormatReport, PortError> =
        |port, request| port.format(request);
    let _: fn(&dyn AuthoringPort, UpgradeRequest) -> Result<UpgradeReport, PortError> =
        |port, request| port.upgrade(request);
    let _: fn(&dyn StaticWriter, LoweringSnapshot) -> Result<LoweredOperations, Diagnostics> =
        |port, snapshot| port.lower(snapshot);
}

#[test]
fn build_and_planning_preserve_typed_async_outcomes() {
    send_sync::<dyn AuthoringUseCases>();
    send_sync::<dyn PlanningUseCases>();
    fn build<'a>(
        port: &'a dyn AuthoringUseCases,
        request: BuildRequest,
    ) -> PortFuture<'a, BuildOutcome> {
        port.build(request)
    }
    fn compose<'a>(
        port: &'a dyn AuthoringUseCases,
        request: ComposeRequest,
    ) -> PortFuture<'a, ComposeOutcome> {
        port.compose(request)
    }
    fn plan<'a>(
        port: &'a dyn PlanningUseCases,
        request: CreatePlanRequest,
    ) -> PortFuture<'a, PlanOutcome> {
        port.create_plan(request)
    }
    let _ = (build, compose, plan);
}

/// A plan set is an index, never an executable plan. This must remain a type error.
/// ```compile_fail
/// use migra_app::planning::PlanSetIndex;
/// use migra_core::BoundPlanBundle;
/// fn executable(index: PlanSetIndex) -> BoundPlanBundle { index }
/// ```
#[test]
fn interface_checks_do_not_install_a_parser_or_compiler_provider() {
    assert_eq!(migra_authoring::TOML_SYNTAX_PROFILE, "toml-1.0");
    assert_eq!(migra_authoring::CANONICAL_PROFILE, "jcs-rfc8785-v1");
}
