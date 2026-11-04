//! Real native catalog composition: authored/typechecked now, execution only
//! with the final grouped native/database integration validation.
use super::*;
use migra_catalog::profile::BuiltinCatalogProfile;
use migra_store::native_catalog::*;

fn registration(
    root: &Arc<ManagedDirectory>,
    profile: &CatalogProfile,
) -> NativeCatalogRegistration {
    NativeCatalogRegistration {
        root: root.clone(),
        location: CatalogLocation {
            root_locator: wire::OpaqueId("registered-native-root".into()),
            relative_name: "state.sqlite".into(),
        },
        scope: CatalogViewKind::Runtime {
            owner: wire::OpaqueId("registered-native-owner".into()),
        },
        profile: profile.clone(),
    }
}
#[test]
fn registered_native_catalog_requires_explicit_creation_and_preserves_original_mode_and_receipt() {
    let fixture = Fixture::new();
    let path = fixture.path.join("composed-catalog");
    let root = Arc::new(directory(&path));
    let fixed = BuiltinCatalogProfile::new(root.profile_id()).unwrap();
    assert!(
        matches!(registration(&root, fixed.profile()).open(NativeCatalogMode::ExistingReadOnly, &call()),
        NativeCatalogOutcome::Rejected { error } if error.code == CatalogErrorCode::Missing)
    );
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    let NativeCatalogOutcome::Opened(created) = registration(&root, fixed.profile()).open(
        NativeCatalogMode::Initialize {
            original_operation: operation("original-native-create"),
        },
        &call(),
    ) else {
        panic!("native creation required")
    };
    assert!(
        matches!(created.creation(), Some(NativeCatalogCreation::Committed { operation_id, .. })
        if operation_id == &operation("original-native-create"))
    );
    assert_eq!(created.profile(), fixed.profile());
    assert_eq!(
        created.session().scope(),
        &CatalogViewKind::Runtime {
            owner: wire::OpaqueId("registered-native-owner".into())
        }
    );
    assert!(matches!(
        created
            .session()
            .lookup(
                operation("original-native-create"),
                catalog_context("lookup-original")
            )
            .unwrap(),
        CatalogOperationObservation::Committed { .. }
    ));
    drop(created);
    // The first native connection is closed before another process-local open.
    let NativeCatalogOutcome::Opened(replayed) = registration(&root, fixed.profile()).open(
        NativeCatalogMode::Initialize {
            original_operation: operation("original-native-create"),
        },
        &call(),
    ) else {
        panic!("original creation replay")
    };
    assert!(
        matches!(replayed.creation(), Some(NativeCatalogCreation::Unchanged { operation_id, .. })
        if operation_id == &operation("original-native-create"))
    );
    drop(replayed);
    let NativeCatalogOutcome::Opened(reader) =
        registration(&root, fixed.profile()).open(NativeCatalogMode::ExistingReadOnly, &call())
    else {
        panic!("open existing read only")
    };
    assert!(reader.creation().is_none());
    drop(reader);
    let mut foreign = registration(&root, fixed.profile());
    foreign.scope = CatalogViewKind::Runtime {
        owner: wire::OpaqueId("another-owner".into()),
    };
    assert!(matches!(
        foreign.open(NativeCatalogMode::ExistingReadOnly, &call()),
        NativeCatalogOutcome::Rejected { .. }
    ));
}
