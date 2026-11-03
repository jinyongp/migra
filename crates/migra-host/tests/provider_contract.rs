use migra_app::execution::{
    AdapterMaterializationPort, AuthorizationPort, RunnerPort, SecretProvider, WriterPort,
};
use migra_host::{
    AuthorizationPolicy, ConformanceStatus, DiscoveryPolicy, ExternalProgramPolicy,
    FactoryConstruction, HOST_FACTORY_DECLARATION, HostProviderFactory, HostProviders,
    ImplementationStatus, MaterializationPolicy, ProviderRole, SecretPolicy,
};

#[test]
fn every_host_role_is_explicit_without_a_runtime_implementation_claim() {
    let declaration = HOST_FACTORY_DECLARATION;
    assert_eq!(declaration.provider_id, "migra.host");
    assert_eq!(
        declaration.implementation,
        ImplementationStatus::NotImplemented
    );
    assert_eq!(declaration.conformance, ConformanceStatus::NotRun);
    assert_eq!(
        declaration.roles,
        [
            ProviderRole::Authorization,
            ProviderRole::SecretLease,
            ProviderRole::ExternalWriter,
            ProviderRole::DetachedRunner,
            ProviderRole::AdapterMaterialization,
        ]
    );
}

#[test]
fn factory_discovery_does_not_grant_authority_or_initialize_a_provider() {
    let declaration = HOST_FACTORY_DECLARATION;
    assert_eq!(
        declaration.construction,
        FactoryConstruction::ExplicitCompositionOnly
    );
    assert_eq!(
        declaration.discovery,
        DiscoveryPolicy::StaticDeclarationsWithoutProviderInitialization
    );
    assert_eq!(
        declaration.authorization,
        AuthorizationPolicy::AuthenticatedIdentityAndCurrentPolicyBeforeEachProtectedAction
    );
    assert_eq!(
        declaration.secrets,
        SecretPolicy::OpaqueLeaseAndScopedDeliveryWithoutPublicSecretBytes
    );
    assert_eq!(
        declaration.external_programs,
        ExternalProgramPolicy::ExactTrustedProgramWithExplicitRoleAndBudget
    );
    assert_eq!(
        declaration.adapter_materialization,
        MaterializationPolicy::VerifyFixedBytesAndTrustWithoutExecutingPackageCode
    );
}

#[test]
fn provider_bundle_retains_dyn_compatible_app_owned_ports() {
    fn consumer(bundle: HostProviders<'_>) {
        let _: &dyn AuthorizationPort = bundle.authorization;
        let _: &dyn SecretProvider = bundle.secrets;
        let _: &dyn WriterPort = bundle.writer;
        let _: &dyn RunnerPort = bundle.runner;
        let _: &dyn AdapterMaterializationPort = bundle.adapter_materialization;
    }
    let _: fn(HostProviders<'_>) = consumer;
    let _: Option<&dyn HostProviderFactory> = None;
}
