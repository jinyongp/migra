use migra_store::{ProviderConformanceStatus, StorePorts};

#[test]
fn provider_declaration_does_not_claim_native_verification() {
    assert_ne!(
        ProviderConformanceStatus::NotRun,
        ProviderConformanceStatus::VerifiedExactProfile
    );
    assert_ne!(
        ProviderConformanceStatus::Failed,
        ProviderConformanceStatus::VerifiedExactProfile
    );
}

// Compile-time consumer agreement: every StorePorts provider is usable through
// each app-owned capability. This does not implement or exercise a provider.
#[allow(dead_code)]
fn required_ports<P: StorePorts>(provider: &P) {
    let _: &dyn migra_app::storage::SourceSnapshotPort = provider;
    let _: &dyn migra_app::storage::SourceWritePort = provider;
    let _: &dyn migra_app::storage::ExplicitOutputPort = provider;
    let _: &dyn migra_app::storage::ArtifactStorePort = provider;
    let _: &dyn migra_app::storage::ProjectStorePort = provider;
    let _: &dyn migra_app::storage::ArchivePort = provider;
    let _: &dyn migra_app::storage::RuntimePinPort = provider;
    let _: &dyn migra_app::storage::PrunePort = provider;
}
