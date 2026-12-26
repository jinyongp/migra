//! Native execution deferred to the final integration group.
use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};

#[test]
fn existing_child_never_creates_and_explicit_private_creation_preserves_native_identity() {
    let fixture = Fixture::new();
    let root = removal_root(&fixture);
    let failure =
        match root.open_private_child("objects", RootMode::ExistingReadWrite, &context(65536)) {
            Err(error) => error,
            Ok(_) => panic!("missing child accepted"),
        };
    assert_eq!(failure.code, PlatformErrorCode::Missing);
    assert!(!failure.may_have_mutated);
    assert!(!fixture.0.join("objects").exists());
    let created = root
        .open_private_child("objects", RootMode::CreatePrivateIfAbsent, &context(65536))
        .unwrap_or_else(|_| panic!("native private creation"));
    let original = created
        .observe_owner(&context(65536))
        .unwrap_or_else(|_| panic!("owner"));
    assert_eq!(original.owner_permissions, 0o700);
    let reopened = root
        .open_private_child("objects", RootMode::CreatePrivateIfAbsent, &context(65536))
        .unwrap_or_else(|_| panic!("original private child"));
    assert_eq!(
        original.directory,
        reopened
            .observe_owner(&context(65536))
            .unwrap_or_else(|_| panic!("owner"))
            .directory
    );
    let readonly = root
        .open_private_child("objects", RootMode::ExistingReadOnly, &context(65536))
        .unwrap_or_else(|_| panic!("read only child"));
    assert!(
        !readonly
            .observe_owner(&context(65536))
            .unwrap_or_else(|_| panic!("owner"))
            .writable_handle
    );
    assert!(matches!(
        readonly.open_private_child(
            "forbidden",
            RootMode::CreatePrivateIfAbsent,
            &context(65536)
        ),
        Err(PlatformError {
            code: PlatformErrorCode::PermissionDenied,
            may_have_mutated: false,
            ..
        })
    ));
    assert!(!fixture.0.join("objects/forbidden").exists());
}
#[test]
fn a_private_file_is_replaced_in_place_and_leaves_nothing_of_the_previous_one() {
    let fixture = Fixture::new();
    let root = removal_root(&fixture);
    let write = |bytes: &[u8]| root.write_private_file("password", bytes, context(65536));
    let names = || {
        let mut names: Vec<_> = fs::read_dir(&fixture.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    for content in [b"first".as_slice(), b"second"] {
        assert!(write(content).is_ok());
        let path = fixture.0.join("password");
        assert_eq!(fs::read(&path).unwrap(), content);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(names(), ["password"]);
    }
    // A refused write keeps the file and leaves no staged content.
    assert!(matches!(
        write(&vec![0; 65537]),
        Err(PlatformError {
            code: PlatformErrorCode::BudgetExceeded,
            ..
        })
    ));
    for name in ["", "..", "nested/password", ".migra-stage-1"] {
        assert!(
            root.write_private_file(name, b"value", context(65536))
                .is_err()
        );
    }
    fs::create_dir(fixture.0.join("folder")).unwrap();
    assert!(
        root.write_private_file("folder", b"value", context(65536))
            .is_err()
    );
    assert_eq!(fs::read(fixture.0.join("password")).unwrap(), b"second");
    assert_eq!(names(), ["folder", "password"]);
    for _ in 0..2 {
        assert!(
            root.remove_private_file("password", &context(65536))
                .is_ok()
        );
        assert_eq!(names(), ["folder"]);
    }
}
#[test]
fn child_registration_rejects_traversal_links_and_permission_repair() {
    let fixture = Fixture::new();
    let root = removal_root(&fixture);
    for name in ["", ".", "..", "../escape", "nested/child", &"a".repeat(256)] {
        assert!(
            root.open_private_child(name, RootMode::CreatePrivateIfAbsent, &context(65536))
                .is_err()
        );
    }
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
    let outside = Fixture::new();
    symlink(&outside.0, fixture.0.join("linked")).unwrap();
    assert!(
        root.open_private_child("linked", RootMode::CreatePrivateIfAbsent, &context(65536))
            .is_err()
    );
    assert_eq!(fs::read_dir(&outside.0).unwrap().count(), 0);
    fs::create_dir(fixture.0.join("public")).unwrap();
    fs::set_permissions(fixture.0.join("public"), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        root.open_private_child("public", RootMode::CreatePrivateIfAbsent, &context(65536))
            .is_err()
    );
    assert_eq!(
        fs::metadata(fixture.0.join("public"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}
#[test]
fn current_parent_permissions_and_creation_budget_precede_namespace_effects() {
    let fixture = Fixture::new();
    let root = removal_root(&fixture);
    let mut no_write = context(65536);
    no_write.max_write_bytes = 0;
    assert!(matches!(
        root.open_private_child("objects", RootMode::CreatePrivateIfAbsent, &no_write),
        Err(PlatformError {
            code: PlatformErrorCode::BudgetExceeded,
            may_have_mutated: false,
            ..
        })
    ));
    assert!(!fixture.0.join("objects").exists());
    fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        root.open_private_child("objects", RootMode::CreatePrivateIfAbsent, &context(65536)),
        Err(PlatformError {
            code: PlatformErrorCode::PermissionDenied,
            may_have_mutated: false,
            ..
        })
    ));
    assert!(!fixture.0.join("objects").exists());
}
