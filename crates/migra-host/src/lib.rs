#![forbid(unsafe_code)]

pub mod authorization;
#[cfg(all(
    any(target_os = "linux", target_os = "macos", windows),
    feature = "release-cache"
))]
pub mod cached_release;
pub mod clock;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod connection_policy;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod credential_files;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod fixture_registration;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod identities;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod local_authorization;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod local_roots;
pub mod protected;
pub mod secrets;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod trusted_program;

use migra_app::execution::{
    AdapterMaterializationPort, AuthorizationPort, RunnerPort, SecretProvider, WriterPort,
};

/// Borrowed provider interfaces supplied by an explicit application composition.
/// No provider instance or default authorization is constructed by this crate.
pub struct HostProviders<'a> {
    pub authorization: &'a dyn AuthorizationPort,
    pub secrets: &'a dyn SecretProvider,
    pub writer: &'a dyn WriterPort,
    pub runner: &'a dyn RunnerPort,
    pub adapter_materialization: &'a dyn AdapterMaterializationPort,
}

pub trait HostProviderFactory: Send + Sync {
    fn declaration(&self) -> &'static HostFactoryDescriptor;
    fn providers(&self) -> HostProviders<'_>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderRole {
    Authorization,
    SecretLease,
    ExternalWriter,
    DetachedRunner,
    AdapterMaterialization,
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
pub enum FactoryConstruction {
    ExplicitCompositionOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryPolicy {
    StaticDeclarationsWithoutProviderInitialization,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationPolicy {
    AuthenticatedIdentityAndCurrentPolicyBeforeEachProtectedAction,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretPolicy {
    OpaqueLeaseAndScopedDeliveryWithoutPublicSecretBytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalProgramPolicy {
    ExactTrustedProgramWithExplicitRoleAndBudget,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaterializationPolicy {
    VerifyFixedBytesAndTrustWithoutExecutingPackageCode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostFactoryDescriptor {
    pub provider_id: &'static str,
    pub roles: &'static [ProviderRole],
    pub implementation: ImplementationStatus,
    pub conformance: ConformanceStatus,
    pub construction: FactoryConstruction,
    pub discovery: DiscoveryPolicy,
    pub authorization: AuthorizationPolicy,
    pub secrets: SecretPolicy,
    pub external_programs: ExternalProgramPolicy,
    pub adapter_materialization: MaterializationPolicy,
}

/// A design declaration, deliberately separate from an initialized factory.
pub const HOST_FACTORY_DECLARATION: HostFactoryDescriptor = HostFactoryDescriptor {
    provider_id: "migra.host",
    roles: &[
        ProviderRole::Authorization,
        ProviderRole::SecretLease,
        ProviderRole::ExternalWriter,
        ProviderRole::DetachedRunner,
        ProviderRole::AdapterMaterialization,
    ],
    implementation: ImplementationStatus::NotImplemented,
    conformance: ConformanceStatus::NotRun,
    construction: FactoryConstruction::ExplicitCompositionOnly,
    discovery: DiscoveryPolicy::StaticDeclarationsWithoutProviderInitialization,
    authorization:
        AuthorizationPolicy::AuthenticatedIdentityAndCurrentPolicyBeforeEachProtectedAction,
    secrets: SecretPolicy::OpaqueLeaseAndScopedDeliveryWithoutPublicSecretBytes,
    external_programs: ExternalProgramPolicy::ExactTrustedProgramWithExplicitRoleAndBudget,
    adapter_materialization:
        MaterializationPolicy::VerifyFixedBytesAndTrustWithoutExecutingPackageCode,
};
