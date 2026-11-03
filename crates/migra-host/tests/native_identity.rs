//! Actual kernel entropy checks, reserved for the final integration group.
#![cfg(target_os = "linux")]
use migra_app::{
    foundation::{CallContext, PortError},
    management::{AllocatedIdentity, IdentityPurpose, IdentitySourcePort},
};
use migra_core::{Budget, ScalarSemantics, StandardScalars};
use migra_host::identities::RandomIdentities;
#[test]
fn native_identity_supply_uses_explicit_budget_and_returns_distinct_opaque_run_ids() {
    let provider = RandomIdentities {
        diagnostics: |_: migra_platform::PlatformError, _: &CallContext| -> PortError {
            panic!("kernel entropy unavailable")
        },
    };
    let call = CallContext {
        correlation_id: StandardScalars
            .identity("native-identity-fixture".into())
            .unwrap(),
        deadline: None,
        budget: Budget {
            limits: [(
                StandardScalars.name("host.identity_bytes".into()).unwrap(),
                32,
            )]
            .into(),
        },
    };
    let mut ids = std::collections::BTreeSet::new();
    for _ in 0..16 {
        let AllocatedIdentity::Run(id) = provider.allocate(&call, IdentityPurpose::Run).unwrap()
        else {
            panic!("wrong purpose")
        };
        assert!(id.as_str().starts_with("run_"));
        assert_eq!(id.as_str().len(), 68);
        assert!(ids.insert(id.as_str().to_owned()));
    }
}
