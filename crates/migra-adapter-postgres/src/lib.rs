#![forbid(unsafe_code)]

pub mod catalog;
mod check;
pub mod credentials;
pub mod crypto;
pub mod driver;
pub mod guard;
pub mod history;
pub mod inspection;
pub mod ledger;
mod observation;
pub mod payload;
pub mod record_codec;
pub mod restore;
pub mod script;
pub mod sql;
pub mod sql_file;

use migra_app::execution::{AdapterDescriptor, StaticWriter, TargetAdapter};

pub struct PostgresProviders<'a> {
    pub target: &'a dyn TargetAdapter,
    pub static_writer: Option<&'a dyn StaticWriter>,
}

pub trait PostgresProviderFactory: Send + Sync {
    fn declaration(&self) -> &'static PlannedPostgresProfile;
    fn descriptor(&self) -> &AdapterDescriptor;
    fn providers(&self) -> PostgresProviders<'_>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImplementationStatus {
    NotImplemented,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConformanceStatus {
    NotRun,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeClosureStatus {
    NotBuilt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationRegistryStatus {
    NotRegistered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DriverSelection {
    pub package: &'static str,
    pub version: &'static str,
    pub installed: bool,
    pub runtime_closure: RuntimeClosureStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Topology {
    Direct,
    SessionPooling,
    TransactionPooling,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TopologyEligibility {
    RequiresDedicatedServerSessionEvidence,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TopologyRequirement {
    pub topology: Topology,
    pub eligibility: TopologyEligibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsPolicy {
    ExplicitConfigurationWithoutAmbientFallbackOrDowngrade,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionPolicy {
    DedicatedOwnedServerSessionForGuardAuthorityEffectAndReceipt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundOperationPolicy {
    RegisteredTypedBoundSingleStatementWithExplicitCodec,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AtomicGroupPolicy {
    SameTransactionResourceWithEffectAndReceiptCommittedTogether,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeScriptPolicy {
    SeparateOpaqueCapabilityWithoutSplittingFallbackOrAtomicPromotion,
    /// A file fixed in a plan, never a script that arrives any other way.
    ReviewedFileOneStatementAtATimeInsideTheGuardedAtomicGroup,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancellationPolicy {
    PoisonOriginalSessionBeforeCancelAttemptAndRequireReconciledResumeOnNewSession,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionLossPolicy {
    InvalidateOriginalHandleAndReconcileBeforeExplicitResume,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeRetentionPolicy {
    OriginalExactRuntimeAndProfileForResumeAndReconcile,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureEvidencePolicy {
    TypedDispatchTransactionReceiptEvidenceWithoutDriverStringInference,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UncertaintyPolicy {
    PreserveOriginalEffectIdentityAndReconcileWithoutAutomaticRedispatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnavailableOutputPolicy {
    RecoverOriginalOutputAndBlockDependentsWithoutReexecutingProducer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryPolicy {
    PreservePhysicalTargetAuthorityAndGuardAcrossDriverChanges,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerPatchPolicy {
    LatestSecurityPatchWithinIntendedMajorWithObservedVersionEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    Inspect,
    Authority,
    Bootstrap,
    TypedBoundExecute,
    AtomicGroupWithReceipt,
    IndependentControl,
    Cancellation,
    PureWriter,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapabilityClaim {
    pub capability: Capability,
    pub provided: bool,
    pub conformance: ConformanceStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PlannedPostgresProfile {
    pub adapter_id: &'static str,
    pub intended_server_majors: &'static [u16],
    pub server_patch: ServerPatchPolicy,
    pub driver: DriverSelection,
    pub implementation: ImplementationStatus,
    pub conformance: ConformanceStatus,
    pub operation_registry: OperationRegistryStatus,
    pub topology_requirements: &'static [TopologyRequirement],
    pub tls: TlsPolicy,
    pub session: SessionPolicy,
    pub bound_operations: BoundOperationPolicy,
    pub atomic_groups: AtomicGroupPolicy,
    pub native_scripts: NativeScriptPolicy,
    pub reviewed_files: NativeScriptPolicy,
    pub cancellation: CancellationPolicy,
    pub connection_loss: ConnectionLossPolicy,
    pub runtime_retention: RuntimeRetentionPolicy,
    pub failure_evidence: FailureEvidencePolicy,
    pub uncertainty: UncertaintyPolicy,
    pub unavailable_output: UnavailableOutputPolicy,
    pub history: HistoryPolicy,
    pub capability_claims: &'static [CapabilityClaim],
}

/// Selection and required guarantees only; this is not an installed AdapterDescriptor.
pub const PLANNED_POSTGRES_PROFILE: PlannedPostgresProfile = PlannedPostgresProfile {
    adapter_id: "migra.postgres",
    intended_server_majors: &[17, 18],
    server_patch:
        ServerPatchPolicy::LatestSecurityPatchWithinIntendedMajorWithObservedVersionEvidence,
    driver: DriverSelection {
        package: "tokio-postgres",
        version: "0.7.18",
        installed: false,
        runtime_closure: RuntimeClosureStatus::NotBuilt,
    },
    implementation: ImplementationStatus::NotImplemented,
    conformance: ConformanceStatus::NotRun,
    operation_registry: OperationRegistryStatus::NotRegistered,
    topology_requirements: &[
        TopologyRequirement {
            topology: Topology::Direct,
            eligibility: TopologyEligibility::RequiresDedicatedServerSessionEvidence,
        },
        TopologyRequirement {
            topology: Topology::SessionPooling,
            eligibility: TopologyEligibility::RequiresDedicatedServerSessionEvidence,
        },
        TopologyRequirement {
            topology: Topology::TransactionPooling,
            eligibility: TopologyEligibility::Rejected,
        },
        TopologyRequirement {
            topology: Topology::Unknown,
            eligibility: TopologyEligibility::Rejected,
        },
    ],
    tls: TlsPolicy::ExplicitConfigurationWithoutAmbientFallbackOrDowngrade,
    session: SessionPolicy::DedicatedOwnedServerSessionForGuardAuthorityEffectAndReceipt,
    bound_operations: BoundOperationPolicy::RegisteredTypedBoundSingleStatementWithExplicitCodec,
    atomic_groups: AtomicGroupPolicy::SameTransactionResourceWithEffectAndReceiptCommittedTogether,
    native_scripts:
        NativeScriptPolicy::SeparateOpaqueCapabilityWithoutSplittingFallbackOrAtomicPromotion,
    reviewed_files: NativeScriptPolicy::ReviewedFileOneStatementAtATimeInsideTheGuardedAtomicGroup,
    cancellation:
        CancellationPolicy::PoisonOriginalSessionBeforeCancelAttemptAndRequireReconciledResumeOnNewSession,
    connection_loss: ConnectionLossPolicy::InvalidateOriginalHandleAndReconcileBeforeExplicitResume,
    runtime_retention: RuntimeRetentionPolicy::OriginalExactRuntimeAndProfileForResumeAndReconcile,
    failure_evidence: FailureEvidencePolicy::TypedDispatchTransactionReceiptEvidenceWithoutDriverStringInference,
    uncertainty:
        UncertaintyPolicy::PreserveOriginalEffectIdentityAndReconcileWithoutAutomaticRedispatch,
    unavailable_output:
        UnavailableOutputPolicy::RecoverOriginalOutputAndBlockDependentsWithoutReexecutingProducer,
    history: HistoryPolicy::PreservePhysicalTargetAuthorityAndGuardAcrossDriverChanges,
    capability_claims: &[
        CapabilityClaim {
            capability: Capability::Inspect,
            provided: false,
            conformance: ConformanceStatus::NotRun,
        },
        CapabilityClaim {
            capability: Capability::Authority,
            provided: false,
            conformance: ConformanceStatus::NotRun,
        },
        CapabilityClaim {
            capability: Capability::Bootstrap,
            provided: false,
            conformance: ConformanceStatus::NotRun,
        },
        CapabilityClaim {
            capability: Capability::TypedBoundExecute,
            provided: false,
            conformance: ConformanceStatus::NotRun,
        },
        CapabilityClaim {
            capability: Capability::AtomicGroupWithReceipt,
            provided: false,
            conformance: ConformanceStatus::NotRun,
        },
        CapabilityClaim {
            capability: Capability::IndependentControl,
            provided: false,
            conformance: ConformanceStatus::NotRun,
        },
        CapabilityClaim {
            capability: Capability::Cancellation,
            provided: false,
            conformance: ConformanceStatus::NotRun,
        },
        CapabilityClaim {
            capability: Capability::PureWriter,
            provided: false,
            conformance: ConformanceStatus::NotRun,
        },
    ],
};
