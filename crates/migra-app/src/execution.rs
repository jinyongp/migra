//! Runtime-neutral execution ports and process-local provider capabilities.
use crate::{CallContext, PortError, PortFuture};
use std::{any::Any, sync::Arc};
mod atomic;
pub use atomic::*;
#[cfg(test)]
#[path = "execution/handles_tests.rs"]
mod handles_tests;
pub use migra_core::ExecutionSecretPurpose as SecretPurpose;
pub use migra_core::*;

/// Opaque provider claim. Only the original provider can recognize its instance
/// brand and private payload type; an actor name, artifact or request field
/// cannot satisfy those checks or replace current authorization revalidation.
/// ```compile_fail
/// let forged = migra_app::execution::AuthHandle { _private: () };
/// ```
pub struct AuthHandle {
    _private: (),
    capability: ProviderCapability,
}
/// Opaque identity claim; authentication belongs to the recognizing provider,
/// which must reject foreign brands and repository-supplied principal payloads.
pub struct IdentityHandle {
    _private: (),
    capability: ProviderCapability,
}

struct ProviderCapability {
    issuer: Arc<()>,
    payload: Box<dyn Any + Send + Sync>,
}
/// One process-local provider-instance brand. Providers keep this issuer and
/// their payload types private. Constructing a different issuer or supplying a
/// principal/DTO as payload cannot impersonate an existing provider instance.
/// Issuance itself grants no authorization: revalidation must also check current
/// policy, scope, action, expiry and revocation before protected operations.
pub struct HandleIssuer {
    brand: Arc<()>,
}
impl HandleIssuer {
    pub fn create() -> Self {
        Self {
            brand: Arc::new(()),
        }
    }
    pub fn issue_identity<T: Any + Send + Sync>(&self, authenticated: T) -> IdentityHandle {
        IdentityHandle {
            _private: (),
            capability: ProviderCapability {
                issuer: Arc::clone(&self.brand),
                payload: Box::new(authenticated),
            },
        }
    }
    pub fn issue_authorization<T: Any + Send + Sync>(&self, authorized: T) -> AuthHandle {
        AuthHandle {
            _private: (),
            capability: ProviderCapability {
                issuer: Arc::clone(&self.brand),
                payload: Box::new(authorized),
            },
        }
    }
    pub fn identity_payload<'a, T: Any + Send + Sync>(
        &self,
        handle: &'a IdentityHandle,
    ) -> Option<&'a T> {
        if !Arc::ptr_eq(&self.brand, &handle.capability.issuer) {
            return None;
        }
        handle.capability.payload.downcast_ref()
    }
    pub fn authorization_payload<'a, T: Any + Send + Sync>(
        &self,
        handle: &'a AuthHandle,
    ) -> Option<&'a T> {
        if !Arc::ptr_eq(&self.brand, &handle.capability.issuer) {
            return None;
        }
        handle.capability.payload.downcast_ref()
    }
}

pub struct AuthorizationQuery<'a> {
    pub ctx: &'a CallContext,
    pub identity: &'a IdentityHandle,
    pub scope: AuthorizationScope,
    pub actions: Vec<AuthorizationAction>,
}
pub struct AuthorizationRecheck<'a> {
    pub ctx: &'a CallContext,
    pub handle: &'a AuthHandle,
    pub scope: AuthorizationScope,
    pub actions: Vec<AuthorizationAction>,
}
pub struct PermitVerdict {
    pub scope: AuthorizationScope,
    pub actions: Vec<AuthorizationAction>,
}
pub enum DeniedVerdict {
    Deny { diagnostics: Diagnostics },
    Unknown { diagnostics: Diagnostics },
}
pub enum AuthorizationDecision {
    Allowed {
        handle: AuthHandle,
        snapshot: Box<AuthorizationSnapshot>,
        verdict: Box<PermitVerdict>,
    },
    Denied {
        snapshot: Box<AuthorizationSnapshot>,
        verdict: DeniedVerdict,
    },
}
pub trait AuthorizationPort: Send + Sync {
    fn snapshot<'a>(
        &'a self,
        req: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>>;
    fn authorize<'a>(
        &'a self,
        req: AuthorizationQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>>;
    fn revalidate<'a>(
        &'a self,
        req: AuthorizationRecheck<'a>,
    ) -> PortFuture<'a, Result<AuthorizationDecision, PortError>>;
}

/// Bound target operations and credential delivery require independent
/// authorizations. A target permit cannot widen into a secret permit.
pub struct CredentialLease<'a> {
    pub auth: &'a AuthHandle,
    pub lease: Box<dyn SecretLease>,
}
pub struct InspectRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub target: InspectionTarget,
    pub requested_facts: Vec<Name>,
    pub include_scope: bool,
    pub credential: Option<CredentialLease<'a>>,
}
pub struct AuthorityQuery<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub target: AuthorityLookupTarget,
    pub lookup: AuthorityLookup,
}
pub struct AuthorityBootstrapRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub binding: BootstrapBinding,
    pub bootstrap_manifest: ArtifactRef,
    pub expected_authority: ExpectedRevision,
    pub expected_absence_evidence: ArtifactRef,
    pub creation_effect_id: EffectId,
    pub credential: Option<CredentialLease<'a>>,
    /// Adoption evidence named by a `bootstrap_version` 2 manifest premise.
    /// Providers reject a premise that differs from their admitted manifest or
    /// names ledgers they cannot compare.
    pub adoption: Option<ArtifactRef>,
}
/// One ledger location requested by a registered history reader. Providers read
/// only these columns there; reader normalization stays outside the adapter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerObservationSpec {
    pub source_id: Name,
    pub schema: Option<String>,
    pub table: String,
    pub columns: Vec<LedgerColumn>,
    pub key: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerColumn {
    pub name: String,
    pub scalar: LedgerScalar,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerScalar {
    Integer,
    Text,
    Blob,
    Boolean,
    Timestamp,
    /// An integer or text column; each cell keeps the class it was read as.
    IntegerOrText,
}
/// `InspectRequest` carries only requested facts. Ledger reads use this
/// separate request so providers without ledger support can refuse it before
/// any transport.
pub struct LedgerObservationRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub target: InspectionTarget,
    pub ledgers: Vec<LedgerObservationSpec>,
    /// Also report what running SQL files that record in `ledgers` needs.
    pub record_check: bool,
    /// Also report what the SQL file committed under this authority revision
    /// left behind.
    pub file_state: Option<i64>,
    /// Also ask these checks.
    pub checks: Option<Checks>,
    pub credential: Option<CredentialLease<'a>>,
}
/// An operator's queries that have to return `true`, asked one at a time
/// without changing anything.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Checks {
    /// Where unqualified names are looked up.
    pub search_path: Vec<String>,
    pub queries: Vec<CheckQuery>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckQuery {
    pub sql: String,
    /// Names of the functions it calls, without their schema.
    pub functions: Vec<String>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckAnswer {
    True,
    False,
    Null,
    /// Anything but one row with one boolean.
    Shape,
    /// It calls a function that may change something, or one that shares its
    /// name with such a function. It was not asked.
    VolatileFunction,
    /// The server refused it with this code.
    Rejected(String),
    /// There was no time left for it.
    TimeLimit,
}
/// Whether this connection could run an operator's SQL files and record them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerRecordCheck {
    /// Strings end where the statement splitter ends them: a backslash in an
    /// ordinary string is a backslash.
    pub conforming_strings: bool,
    /// The role may lock every requested ledger against other writers.
    pub lockable: bool,
    /// Columns of the requested ledgers that a new row must give a value.
    pub required: Vec<String>,
}
/// One observed cell in its provider-neutral spelling. Integers are decimal
/// text, blobs lowercase hex and timestamps UTC RFC 3339 with microseconds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LedgerValue {
    Null,
    Integer(String),
    Text(String),
    Blob(String),
    Boolean(bool),
    Timestamp(String),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedLedgerColumn {
    pub name: String,
    /// The provider's own spelling of the declared type.
    pub declared_type: String,
    pub not_null: bool,
}
/// Definition of the requested columns as the provider found them.
/// `attributes` holds provider-specific table properties, sorted by name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerDefinition {
    pub schema: Option<String>,
    pub table: String,
    pub columns: Vec<ObservedLedgerColumn>,
    pub key: Vec<String>,
    pub attributes: Vec<(String, String)>,
}
/// Adapter definition and raw rows of one ledger, kept apart so callers can
/// freeze them as separate artifacts. Rows follow the requested key order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedLedger {
    pub source_id: Name,
    pub definition: LedgerDefinition,
    pub rows: Vec<Vec<LedgerValue>>,
}
pub struct LedgerObservationReport {
    pub ledgers: Vec<ObservedLedger>,
    /// Present exactly when the request asked for it.
    pub record_check: Option<LedgerRecordCheck>,
    /// The state the requested file left, as its adapter wrote it.
    pub file_state: Option<Vec<u8>>,
    /// One for each requested check.
    pub checks: Vec<CheckAnswer>,
    pub stamp: ObservationStamp,
}
pub enum BootstrapReport {
    Confirmed {
        record: BootstrapRecord,
        creation_receipt: ArtifactRef,
        authority_revision: Revision,
        stamp: ObservationStamp,
    },
    Existing {
        record: BootstrapRecord,
        creation_receipt: ArtifactRef,
        stamp: ObservationStamp,
        replayed: bool,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        recovery: BootstrapRecoveryKey,
        evidence: Vec<ArtifactRef>,
    },
}
pub struct GuardRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub binding: ExecutionBinding,
    pub expected_authority: ExpectedRevision,
    pub required_capabilities: Vec<Name>,
    pub credential: Option<CredentialLease<'a>>,
}
pub struct ControlRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub binding: ExecutionBinding,
    pub attempt: AttemptRef,
    pub expected_authority_revision: Revision,
    pub locator: Option<ArtifactRef>,
    pub credential: Option<CredentialLease<'a>>,
}
/// Read-only target capability. Planning and binding can consume this port
/// without a provider for authority writes or guarded execution.
pub trait TargetInspector: Send + Sync {
    fn inspect<'a>(
        &'a self,
        req: InspectRequest<'a>,
    ) -> PortFuture<'a, Result<Inspection, PortError>>;
}
/// Read-only ledger capability, separate from `TargetInspector` so existing
/// inspectors and stdio v1 providers keep their request shape.
pub trait LedgerInspector: Send + Sync {
    fn observe_ledgers<'a>(
        &'a self,
        req: LedgerObservationRequest<'a>,
    ) -> PortFuture<'a, Result<LedgerObservationReport, PortError>>;
}
pub trait AuthorityBootstrapper: Send + Sync {
    fn initialize_authority<'a>(
        &'a self,
        req: AuthorityBootstrapRequest<'a>,
    ) -> PortFuture<'a, BootstrapReport>;
}
pub trait TargetAdapter: TargetInspector + AuthorityBootstrapper {
    fn read_authority<'a>(
        &'a self,
        req: AuthorityQuery<'a>,
    ) -> PortFuture<'a, Result<AuthorityObservation, PortError>>;
    fn open_guarded<'a>(
        &'a self,
        req: GuardRequest<'a>,
    ) -> PortFuture<'a, Result<Box<dyn GuardedExecution>, PortError>>;
    fn open_control<'a>(
        &'a self,
        req: ControlRequest<'a>,
    ) -> PortFuture<'a, Result<Box<dyn ExecutionControl>, PortError>>;
}
pub struct ValidationRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub expected_authority_revision: Revision,
    pub preconditions: Vec<Precondition>,
    pub required_capabilities: Vec<Name>,
}
pub struct AdmissionRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub binding: ExecutionBinding,
    pub mode: AdmissionMode,
    pub expected_authority_revision: Revision,
    pub effect_intents: Vec<EffectIntent>,
}
pub enum AdmissionOutcome {
    New {
        change: AdmissionChange,
        record: AdmissionRecord,
        tickets: Vec<EffectTicket>,
        reservation_receipt: Option<ArtifactRef>,
        authority_revision: Revision,
    },
    Existing {
        change: AdmissionChange,
        record: AdmissionRecord,
        tickets: Vec<EffectTicket>,
        reservation_receipt: Option<ArtifactRef>,
        authority_revision: Revision,
        replayed: bool,
        stamp: ObservationStamp,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        recovery: RecoveryKey,
        evidence: Vec<ArtifactRef>,
    },
}
pub struct DispatchRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub ticket: EffectTicket,
    pub unit: ExecutionUnit,
    pub expected_authority_revision: Revision,
}
/// Owned, non-Clone, non-Serialize write session. Mutable methods serialize
/// operations on one handle. `close` consumes ownership and confirms only the
/// facts in its report; dropping its future proves no cleanup or rollback.
/// ```compile_fail
/// fn duplicate(handle: Box<dyn migra_app::execution::GuardedExecution>) {
///     let second = handle.clone();
/// }
/// ```
/// ```compile_fail
/// use migra_app::execution::{DispatchRequest, GuardedExecution};
/// fn two_writes<'a>(handle: &'a mut dyn GuardedExecution,
///     first_request: DispatchRequest<'a>, second_request: DispatchRequest<'a>) {
///     let first = handle.dispatch(first_request);
///     let second = handle.dispatch(second_request);
///     drop((first, second));
/// }
/// ```
pub trait GuardedExecution: Send {
    fn validate<'a>(
        &'a mut self,
        req: ValidationRequest<'a>,
    ) -> PortFuture<'a, Result<ValidationReport, PortError>>;
    fn admit<'a>(&'a mut self, req: AdmissionRequest<'a>) -> PortFuture<'a, AdmissionOutcome>;
    fn dispatch<'a>(&'a mut self, req: DispatchRequest<'a>) -> PortFuture<'a, DispatchReport>;
    fn close(self: Box<Self>) -> PortFuture<'static, CloseReport>;
}
pub struct ObserveRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub attempt: AttemptRef,
    pub expected_authority_revision: Revision,
    pub requested: Vec<Name>,
    pub receipt: Option<ArtifactRef>,
    pub job: Option<ArtifactRef>,
}
pub struct CancelRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub attempt: AttemptRef,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub expected_authority_revision: Revision,
    pub expected_effect_revision: Revision,
}
pub enum CancelOutcome {
    Recorded {
        request_id: RequestId,
        revision: Revision,
        receipt: ArtifactRef,
        delivery: CancelDelivery,
        subsequent_dispatch: SubsequentDispatch,
        stamp: ObservationStamp,
    },
    AlreadyRecorded {
        request_id: RequestId,
        receipt: ArtifactRef,
        revision: Revision,
        stamp: ObservationStamp,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        recovery: Box<RecoveryKey>,
        evidence: Vec<ArtifactRef>,
    },
}
pub trait ExecutionControl: Send + Sync {
    fn observe<'a>(
        &'a self,
        req: ObserveRequest<'a>,
    ) -> PortFuture<'a, Result<EffectObservation, PortError>>;
    fn request_cancel<'a>(&'a self, req: CancelRequest<'a>) -> PortFuture<'a, CancelOutcome>;
}
pub trait StaticWriter: Send + Sync {
    fn lower(&self, snapshot: LoweringSnapshot) -> Result<LoweredOperations, Diagnostics>;
}
pub struct WriterRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub request_id: RequestId,
    pub compile_attempt: CompileAttemptId,
    pub meaning_digest: Digest,
    pub program: TrustedProgram,
    pub input: LoweringSnapshot,
    pub staging_manifest: ArtifactRef,
    pub expected_attempt_revision: ExpectedRevision,
}
pub enum WriterReport {
    Complete {
        result: Box<WriterResult>,
    },
    Running {
        compile_attempt: CompileAttemptId,
        locator: ArtifactRef,
        revision: Revision,
    },
    Rejected {
        error: PortError,
    },
    Failed {
        compile_attempt: CompileAttemptId,
        receipt: ArtifactRef,
        diagnostics: Diagnostics,
        revision: Revision,
    },
    Unknown {
        compile_attempt: CompileAttemptId,
        evidence: Vec<ArtifactRef>,
        expected_attempt_revision: ExpectedRevision,
    },
}
pub struct WriterQuery<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub compile_attempt: CompileAttemptId,
    pub meaning_digest: Digest,
    pub program: TrustedProgram,
}
pub struct WriterStopRequest<'a> {
    pub query: WriterQuery<'a>,
    pub request_id: RequestId,
    pub expected_attempt_revision: Revision,
}
pub enum WriterStopOutcome {
    ConfirmedStopped {
        receipt: ArtifactRef,
        revision: Revision,
    },
    Requested {
        receipt: ArtifactRef,
        revision: Revision,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        compile_attempt: CompileAttemptId,
        evidence: Vec<ArtifactRef>,
    },
}
pub trait WriterPort: Send + Sync {
    fn compile<'a>(&'a self, req: WriterRequest<'a>) -> PortFuture<'a, WriterReport>;
    fn observe<'a>(&'a self, req: WriterQuery<'a>) -> PortFuture<'a, WriterReport>;
    fn request_stop<'a>(&'a self, req: WriterStopRequest<'a>) -> PortFuture<'a, WriterStopOutcome>;
}
pub struct RunnerInspectRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub runner: RunnerRef,
    pub live: bool,
}
pub struct RunnerSubmission<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub runner: RunnerRef,
    pub binding: ExecutionBinding,
    pub pins: ExecutionPins,
    pub expected_request_revision: ExpectedRevision,
}
pub enum RunnerOutcome {
    Accepted {
        acceptance: RunnerAcceptance,
    },
    Existing {
        acceptance: RunnerAcceptance,
        replayed: bool,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        recovery: RecoveryKey,
        evidence: Vec<ArtifactRef>,
    },
}
pub struct RunnerQuery<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub runner: RunnerRef,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub run_id: Option<RunId>,
    pub job_locator: Option<ArtifactRef>,
}
pub struct RunnerControlRequest<'a> {
    pub query: RunnerQuery<'a>,
    pub cancel_request_id: RequestId,
    pub expected_run_revision: Revision,
    pub expected_request_revision: Revision,
}
pub trait RunnerPort: Send + Sync {
    fn inspect<'a>(
        &'a self,
        req: RunnerInspectRequest<'a>,
    ) -> PortFuture<'a, Result<RunnerInspection, PortError>>;
    fn submit<'a>(&'a self, req: RunnerSubmission<'a>) -> PortFuture<'a, RunnerOutcome>;
    fn observe<'a>(
        &'a self,
        req: RunnerQuery<'a>,
    ) -> PortFuture<'a, Result<RunnerObservation, PortError>>;
    fn request_cancel<'a>(&'a self, req: RunnerControlRequest<'a>)
    -> PortFuture<'a, CancelOutcome>;
}
pub struct ApplyRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub binding: ExecutionBinding,
    pub owner: ExecutionOwner,
    pub expected_authority_revision: Revision,
}
pub struct RunRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub binding: ExecutionBinding,
    pub run_id: RunId,
    pub expected_run_revision: Revision,
}
pub struct ResumeRequest<'a> {
    pub run: RunRequest<'a>,
    pub recovery: ArtifactRef,
    pub owner: ExecutionOwner,
}
pub struct RunCancelRequest<'a> {
    pub run: RunRequest<'a>,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub expected_request_revision: ExpectedRevision,
}
pub struct WaitRunRequest<'a> {
    pub run: RunRequest<'a>,
    pub until: WaitUntil,
}
pub enum ExecutionOutcome {
    Returned {
        result: ExecutionResult,
    },
    Accepted {
        acceptance: RunnerAcceptance,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        recovery: RecoveryKey,
        evidence: Vec<ArtifactRef>,
    },
}
pub trait ExecutionUseCases: Send + Sync {
    fn apply<'a>(&'a self, req: ApplyRequest<'a>) -> PortFuture<'a, ExecutionOutcome>;
    fn reconcile<'a>(
        &'a self,
        req: RunRequest<'a>,
    ) -> PortFuture<'a, Result<ExecutionResult, PortError>>;
    fn resume<'a>(&'a self, req: ResumeRequest<'a>) -> PortFuture<'a, ExecutionOutcome>;
    fn cancel<'a>(&'a self, req: RunCancelRequest<'a>) -> PortFuture<'a, CancelOutcome>;
    fn wait<'a>(
        &'a self,
        req: WaitRunRequest<'a>,
    ) -> PortFuture<'a, Result<WaitOutcome, PortError>>;
}
pub struct SecretRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub provider: ArtifactRef,
    pub purpose: SecretPurpose,
    pub required_lifetime: DurationMs,
    pub detachable: bool,
}
pub struct SecretDeliveryRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub recipient: TrustedProgram,
    pub channel: SecretDelivery,
}
pub struct SecretRefreshRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub required_lifetime: DurationMs,
}
pub struct BuiltinSecretUse<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub recipient: BuiltinSecretRecipient,
    pub purpose: SecretPurpose,
}
/// The byte borrow may be used only during `accept`; no future or byte-bearing
/// return value crosses this callback boundary. This trusted recipient contract
/// does not claim to sandbox a malicious in-process implementation.
pub struct SecretBytesView<'a> {
    pub bytes: &'a [u8],
}
pub trait BuiltinSecretConsumer: Send {
    fn accept(&mut self, secret: SecretBytesView<'_>) -> Result<(), PortError>;
}
pub trait SecretProvider: Send + Sync {
    fn resolve<'a>(
        &'a self,
        req: SecretRequest<'a>,
    ) -> PortFuture<'a, Result<Box<dyn SecretLease>, PortError>>;
}
/// Protected leases have no serialization or raw-debug contract.
/// ```compile_fail
/// fn export_secret(lease: &dyn migra_app::execution::SecretLease) {
///     let _ = serde_json::to_value(lease);
/// }
/// ```
pub trait SecretLease: Send {
    fn metadata(&self) -> SecretMetadata;
    fn deliver<'a>(
        &'a mut self,
        req: SecretDeliveryRequest<'a>,
    ) -> PortFuture<'a, Result<SecretDeliveryReceipt, PortError>>;
    /// Authorization may await current policy before `accept`. The byte borrow
    /// itself remains synchronous and never survives an await or the callback.
    fn with_builtin_consumer<'a>(
        &'a mut self,
        req: BuiltinSecretUse<'a>,
        consumer: &'a mut dyn BuiltinSecretConsumer,
    ) -> PortFuture<'a, Result<SecretUseReceipt, PortError>>;
    fn refresh<'a>(
        &'a mut self,
        req: SecretRefreshRequest<'a>,
    ) -> PortFuture<'a, Result<SecretMetadata, PortError>>;
    fn close(self: Box<Self>) -> PortFuture<'static, Result<SecretMetadata, PortError>>;
}
pub struct AdapterMaterializationRequest<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub actor: &'a ActorScope,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub adapter_id: AdapterId,
    pub source: AdapterPackageSource,
    pub platform: Name,
    pub trust_snapshot: ArtifactRef,
    pub allowed_sources: Vec<ArtifactRef>,
    pub destination_profile: ArtifactRef,
    pub expected_installation: ExpectedRevision,
}
pub enum AdapterMaterializationOutcome {
    Materialized {
        value: AdapterMaterialization,
    },
    Existing {
        value: AdapterMaterialization,
        replayed: bool,
    },
    Missing {
        required: Vec<ArtifactRef>,
        diagnostics: Diagnostics,
    },
    Rejected {
        error: PortError,
    },
    Unknown {
        request_id: RequestId,
        meaning_digest: Digest,
        destination_profile: ArtifactRef,
        evidence: Vec<ArtifactRef>,
    },
}
pub struct AdapterMaterializationQuery<'a> {
    pub ctx: &'a CallContext,
    pub auth: &'a AuthHandle,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub adapter_id: AdapterId,
    pub platform: Name,
    pub destination_profile: ArtifactRef,
}
pub trait AdapterMaterializationPort: Send + Sync {
    fn materialize<'a>(
        &'a self,
        req: AdapterMaterializationRequest<'a>,
    ) -> PortFuture<'a, AdapterMaterializationOutcome>;
    fn lookup<'a>(
        &'a self,
        req: AdapterMaterializationQuery<'a>,
    ) -> PortFuture<'a, Result<AdapterMaterializationOutcome, PortError>>;
}
