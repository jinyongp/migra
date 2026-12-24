use migra_adapter_postgres::*;
use migra_app::execution::{ExecutionControl, GuardedExecution, StaticWriter, TargetAdapter};

#[test]
fn selected_driver_is_data_without_an_installed_or_verified_profile_claim() {
    let profile = PLANNED_POSTGRES_PROFILE;
    assert_eq!(profile.intended_server_majors, [17, 18]);
    assert_eq!(profile.driver.package, "tokio-postgres");
    assert_eq!(profile.driver.version, "0.7.18");
    assert!(!profile.driver.installed);
    assert_eq!(
        profile.driver.runtime_closure,
        RuntimeClosureStatus::NotBuilt
    );
    assert_eq!(profile.implementation, ImplementationStatus::NotImplemented);
    assert_eq!(profile.conformance, ConformanceStatus::NotRun);
    assert_eq!(
        profile.operation_registry,
        OperationRegistryStatus::NotRegistered
    );
    assert!(!profile.capability_claims.is_empty());
    assert!(
        profile
            .capability_claims
            .iter()
            .all(|claim| { !claim.provided && claim.conformance == ConformanceStatus::NotRun })
    );
}

#[test]
fn topology_requires_server_session_evidence_and_rejects_transaction_pooling() {
    let requirements = PLANNED_POSTGRES_PROFILE.topology_requirements;
    for topology in [Topology::Direct, Topology::SessionPooling] {
        let requirement = requirements
            .iter()
            .find(|entry| entry.topology == topology)
            .unwrap();
        assert_eq!(
            requirement.eligibility,
            TopologyEligibility::RequiresDedicatedServerSessionEvidence
        );
    }
    for topology in [Topology::TransactionPooling, Topology::Unknown] {
        let requirement = requirements
            .iter()
            .find(|entry| entry.topology == topology)
            .unwrap();
        assert_eq!(requirement.eligibility, TopologyEligibility::Rejected);
    }
}

#[test]
fn driver_defaults_and_opaque_scripts_cannot_expand_atomic_support() {
    let profile = PLANNED_POSTGRES_PROFILE;
    assert_eq!(
        profile.tls,
        TlsPolicy::ExplicitConfigurationWithoutAmbientFallbackOrDowngrade
    );
    assert_eq!(
        profile.session,
        SessionPolicy::DedicatedOwnedServerSessionForGuardAuthorityEffectAndReceipt
    );
    assert_eq!(
        profile.bound_operations,
        BoundOperationPolicy::RegisteredTypedBoundSingleStatementWithExplicitCodec
    );
    assert_eq!(
        profile.atomic_groups,
        AtomicGroupPolicy::SameTransactionResourceWithEffectAndReceiptCommittedTogether
    );
    assert_eq!(
        profile.native_scripts,
        NativeScriptPolicy::SeparateOpaqueCapabilityWithoutSplittingFallbackOrAtomicPromotion
    );
    assert_eq!(
        profile.reviewed_files,
        NativeScriptPolicy::ReviewedFileOneStatementAtATimeInsideTheGuardedAtomicGroup
    );
}

#[test]
fn late_cancel_and_missing_output_never_authorize_automatic_producer_replay() {
    let profile = PLANNED_POSTGRES_PROFILE;
    assert_eq!(
        profile.cancellation,
        CancellationPolicy::PoisonOriginalSessionBeforeCancelAttemptAndRequireReconciledResumeOnNewSession
    );
    assert_eq!(
        profile.uncertainty,
        UncertaintyPolicy::PreserveOriginalEffectIdentityAndReconcileWithoutAutomaticRedispatch
    );
    assert_eq!(
        profile.unavailable_output,
        UnavailableOutputPolicy::RecoverOriginalOutputAndBlockDependentsWithoutReexecutingProducer
    );
    assert_eq!(
        profile.history,
        HistoryPolicy::PreservePhysicalTargetAuthorityAndGuardAcrossDriverChanges
    );
    assert_eq!(
        profile.connection_loss,
        ConnectionLossPolicy::InvalidateOriginalHandleAndReconcileBeforeExplicitResume
    );
    assert_eq!(
        profile.runtime_retention,
        RuntimeRetentionPolicy::OriginalExactRuntimeAndProfileForResumeAndReconcile
    );
    assert_eq!(
        profile.failure_evidence,
        FailureEvidencePolicy::TypedDispatchTransactionReceiptEvidenceWithoutDriverStringInference
    );
}

#[test]
fn common_interfaces_remain_driver_independent_and_dyn_compatible() {
    let _: Option<Box<dyn TargetAdapter>> = None;
    let _: Option<Box<dyn GuardedExecution>> = None;
    let _: Option<Box<dyn ExecutionControl>> = None;
    let _: Option<Box<dyn StaticWriter>> = None;
}

#[test]
fn postgres_factory_declares_borrowed_common_ports_without_initializing_them() {
    fn consumer(providers: PostgresProviders<'_>) {
        let _: &dyn TargetAdapter = providers.target;
        let _: Option<&dyn StaticWriter> = providers.static_writer;
    }
    let _: fn(PostgresProviders<'_>) = consumer;
    let _: Option<&dyn PostgresProviderFactory> = None;
}
