use super::*;
struct AuthenticatedSubject {
    principal: &'static str,
}
struct AuthorizedPermit {
    policy_revision: u64,
}
#[test]
fn handles_require_both_the_original_instance_brand_and_private_payload_type() {
    let original = HandleIssuer::create();
    let foreign = HandleIssuer::create();
    let identity = original.issue_identity(AuthenticatedSubject {
        principal: "principal/a",
    });
    assert_eq!(
        original
            .identity_payload::<AuthenticatedSubject>(&identity)
            .unwrap()
            .principal,
        "principal/a"
    );
    assert!(
        foreign
            .identity_payload::<AuthenticatedSubject>(&identity)
            .is_none()
    );
    assert!(original.identity_payload::<String>(&identity).is_none());
    let forged = foreign.issue_identity(AuthenticatedSubject {
        principal: "principal/a",
    });
    assert!(
        original
            .identity_payload::<AuthenticatedSubject>(&forged)
            .is_none()
    );
    let permit = original.issue_authorization(AuthorizedPermit { policy_revision: 7 });
    assert_eq!(
        original
            .authorization_payload::<AuthorizedPermit>(&permit)
            .unwrap()
            .policy_revision,
        7
    );
    assert!(
        foreign
            .authorization_payload::<AuthorizedPermit>(&permit)
            .is_none()
    );
    assert!(
        original
            .authorization_payload::<AuthenticatedSubject>(&permit)
            .is_none()
    );
}
#[test]
fn caller_owned_dtos_and_recreated_instances_never_become_existing_authority() {
    let provider = HandleIssuer::create();
    let caller = HandleIssuer::create();
    let forged = caller.issue_authorization("root".to_owned());
    assert!(provider.authorization_payload::<String>(&forged).is_none());
    let issued = provider.issue_authorization(AuthorizedPermit { policy_revision: 1 });
    drop(provider);
    let restarted = HandleIssuer::create();
    assert!(
        restarted
            .authorization_payload::<AuthorizedPermit>(&issued)
            .is_none()
    );
}
