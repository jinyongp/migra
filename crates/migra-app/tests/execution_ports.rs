//! Compile-time consumer checks only. Pending fakes do not report a database
//! result, create an authority, or claim provider conformance.
use migra_app::execution::*;
use migra_app::{PortError, PortFuture};
use std::{cell::Cell, future::pending};

struct NonPostgresAdapter;

// Cell intentionally permits Send without requiring Sync from a write handle.
struct OwnedWriteHandle {
    _not_sync: Cell<usize>,
}

struct IndependentControl;

impl TargetInspector for NonPostgresAdapter {
    fn inspect<'a>(
        &'a self,
        _req: InspectRequest<'a>,
    ) -> PortFuture<'a, Result<Inspection, PortError>> {
        Box::pin(pending())
    }
}

impl AuthorityBootstrapper for NonPostgresAdapter {
    fn initialize_authority<'a>(
        &'a self,
        _req: AuthorityBootstrapRequest<'a>,
    ) -> PortFuture<'a, BootstrapReport> {
        Box::pin(pending())
    }
}

impl TargetAdapter for NonPostgresAdapter {
    fn read_authority<'a>(
        &'a self,
        _req: AuthorityQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorityObservation, PortError>> {
        Box::pin(pending())
    }
    fn open_guarded<'a>(
        &'a self,
        _req: GuardRequest<'a>,
    ) -> PortFuture<'a, Result<Box<dyn GuardedExecution>, PortError>> {
        Box::pin(pending())
    }

    fn open_control<'a>(
        &'a self,
        _req: ControlRequest<'a>,
    ) -> PortFuture<'a, Result<Box<dyn ExecutionControl>, PortError>> {
        Box::pin(pending())
    }
}

impl GuardedExecution for OwnedWriteHandle {
    fn validate<'a>(
        &'a mut self,
        _req: ValidationRequest<'a>,
    ) -> PortFuture<'a, Result<ValidationReport, PortError>> {
        Box::pin(pending())
    }

    fn admit<'a>(&'a mut self, _req: AdmissionRequest<'a>) -> PortFuture<'a, AdmissionOutcome> {
        Box::pin(pending())
    }

    fn dispatch<'a>(&'a mut self, _req: DispatchRequest<'a>) -> PortFuture<'a, DispatchReport> {
        Box::pin(pending())
    }

    fn close(self: Box<Self>) -> PortFuture<'static, CloseReport> {
        Box::pin(pending())
    }
}

impl ExecutionControl for IndependentControl {
    fn observe<'a>(
        &'a self,
        _req: ObserveRequest<'a>,
    ) -> PortFuture<'a, Result<EffectObservation, PortError>> {
        Box::pin(pending())
    }

    fn request_cancel<'a>(&'a self, _req: CancelRequest<'a>) -> PortFuture<'a, CancelOutcome> {
        Box::pin(pending())
    }
}

#[test]
fn non_postgres_consumers_implement_the_same_runtime_neutral_execution_ports() {
    let _: Box<dyn TargetAdapter> = Box::new(NonPostgresAdapter);
    let _: Box<dyn GuardedExecution> = Box::new(OwnedWriteHandle {
        _not_sync: Cell::new(0),
    });
    let _: Box<dyn ExecutionControl> = Box::new(IndependentControl);
}

#[test]
fn every_execution_host_and_use_case_port_remains_dyn_compatible() {
    let _: Option<&dyn AuthorizationPort> = None;
    let _: Option<&dyn AuthorityBootstrapper> = None;
    let _: Option<&dyn TargetAdapter> = None;
    let _: Option<Box<dyn GuardedExecution>> = None;
    let _: Option<&dyn ExecutionControl> = None;
    let _: Option<&dyn StaticWriter> = None;
    let _: Option<&dyn WriterPort> = None;
    let _: Option<&dyn RunnerPort> = None;
    let _: Option<&dyn ExecutionUseCases> = None;
    let _: Option<&dyn SecretProvider> = None;
    let _: Option<Box<dyn SecretLease>> = None;
    let _: Option<&mut dyn BuiltinSecretConsumer> = None;
    let _: Option<&dyn AdapterMaterializationPort> = None;
}

#[test]
fn shared_providers_and_control_are_send_sync_and_owned_leases_are_send() {
    fn send<T: Send + ?Sized>() {}
    fn send_sync<T: Send + Sync + ?Sized>() {}
    send_sync::<dyn AuthorizationPort>();
    send_sync::<dyn AuthorityBootstrapper>();
    send_sync::<dyn TargetAdapter>();
    send_sync::<dyn ExecutionControl>();
    send_sync::<dyn StaticWriter>();
    send_sync::<dyn WriterPort>();
    send_sync::<dyn RunnerPort>();
    send_sync::<dyn ExecutionUseCases>();
    send_sync::<dyn SecretProvider>();
    send_sync::<dyn AdapterMaterializationPort>();
    send::<dyn GuardedExecution>();
    send::<dyn SecretLease>();
    send::<dyn BuiltinSecretConsumer>();
    send::<PortFuture<'static, ()>>();
    send::<OwnedWriteHandle>();
}

#[test]
fn independent_control_calls_do_not_borrow_the_mutable_write_handle() {
    type PendingCalls<'a> = (
        PortFuture<'a, DispatchReport>,
        PortFuture<'a, Result<EffectObservation, PortError>>,
        PortFuture<'a, CancelOutcome>,
    );
    fn independent<'a>(
        writer: &'a mut dyn GuardedExecution,
        control: &'a dyn ExecutionControl,
        dispatch: DispatchRequest<'a>,
        observe: ObserveRequest<'a>,
        cancel: CancelRequest<'a>,
    ) -> PendingCalls<'a> {
        (
            writer.dispatch(dispatch),
            control.observe(observe),
            control.request_cancel(cancel),
        )
    }
    let _: for<'a> fn(
        &'a mut dyn GuardedExecution,
        &'a dyn ExecutionControl,
        DispatchRequest<'a>,
        ObserveRequest<'a>,
        CancelRequest<'a>,
    ) -> PendingCalls<'a> = independent;
}

#[test]
fn close_consumes_the_write_handle_and_returns_an_owned_cleanup_future() {
    let writer: Box<dyn GuardedExecution> = Box::new(OwnedWriteHandle {
        _not_sync: Cell::new(0),
    });
    let cleanup: PortFuture<'static, CloseReport> = writer.close();
    // Dropping the pending cleanup future records no successful close/rollback.
    drop(cleanup);
}
