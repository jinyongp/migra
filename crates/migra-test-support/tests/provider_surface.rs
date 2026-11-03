use migra_app::{CallContext, PortError, PortFuture};
use migra_core::Diagnostics;
use migra_test_support::{
    AssertionReport, BoundaryReached, Expectation, FaultId, FaultSpec, FixtureCleanup, FixtureSpec,
    Harness, HarnessFactory, TraceEvent,
};

// Compile-time consumer wiring only; no concrete factory/provider is implemented.
fn create(
    factory: &dyn HarnessFactory,
    fixture: FixtureSpec,
) -> Result<Box<dyn Harness>, Diagnostics> {
    factory.create(fixture)
}

fn wait<'a>(
    harness: &'a mut dyn Harness,
    id: FaultId,
    context: CallContext,
) -> PortFuture<'a, Result<BoundaryReached, PortError>> {
    harness.await_boundary(id, context)
}

fn close(harness: Box<dyn Harness>, context: CallContext) -> PortFuture<'static, FixtureCleanup> {
    harness.close(context)
}

#[test]
fn provider_can_inject_an_object_safe_factory_and_owned_harness() {
    type Create = fn(&dyn HarnessFactory, FixtureSpec) -> Result<Box<dyn Harness>, Diagnostics>;
    type Wait = for<'a> fn(
        &'a mut dyn Harness,
        FaultId,
        CallContext,
    ) -> PortFuture<'a, Result<BoundaryReached, PortError>>;
    type Close = fn(Box<dyn Harness>, CallContext) -> PortFuture<'static, FixtureCleanup>;
    let _: Create = create;
    let _: Wait = wait;
    let _: Close = close;
    let _: Option<&dyn HarnessFactory> = None;
    let _: Option<Box<dyn Harness>> = None;
}

#[test]
fn harness_consumer_signatures_cover_control_trace_and_assertion_boundaries() {
    fn consume(
        harness: &mut dyn Harness,
        fault: FaultSpec,
        id: FaultId,
        expected: Vec<Expectation>,
    ) {
        let _: Result<(), Diagnostics> = harness.arm(fault);
        let _: Result<(), Diagnostics> = harness.release(id);
        let _: Vec<TraceEvent> = harness.trace(0);
        let _: Vec<migra_test_support::TraceCoverage> = harness.probe_coverage(0);
        let _: Vec<migra_test_support::CollectedOutput> = harness.collected_output();
        let _: AssertionReport = harness.evaluate(expected);
    }
    let _: fn(&mut dyn Harness, FaultSpec, FaultId, Vec<Expectation>) = consume;
}

#[test]
fn common_suite_depends_only_on_core_contracts_app_and_wire_derive() {
    let parsed = taplo::parser::parse(include_str!("../Cargo.toml"));
    assert!(parsed.errors.is_empty());
    let dom = parsed.into_dom();
    assert!(dom.validate().is_ok());
    let value = serde_json::to_value(dom).unwrap();
    let dependencies = value["dependencies"].as_object().unwrap();
    let actual: std::collections::BTreeSet<_> = dependencies.keys().map(String::as_str).collect();
    let allowed =
        std::collections::BTreeSet::from(["migra-core", "migra-contracts", "migra-app", "serde"]);
    assert_eq!(actual, allowed);
    assert!(value.get("bin").is_none());
}
