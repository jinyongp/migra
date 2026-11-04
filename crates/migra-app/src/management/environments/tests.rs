use super::*;
use crate::{
    execution::HandleIssuer,
    foundation::{CallContext, UseCaseContext},
};
use migra_contracts::{UInt64Decimal, codec, raw_core};
use migra_core::{self as c, ScalarSemantics, StandardScalars};

fn reference() -> ArtifactRef {
    ArtifactRef {
        kind: "migra.environment_record".into(),
        format_revision: 1,
        digest: codec::sha256(b"fixture"),
        byte_length: UInt64Decimal("7".into()),
    }
}
fn context() -> ManagementContext {
    let identity = |value: &str| value.to_owned();
    let policy = raw_core::artifact(&reference()).unwrap();
    ManagementContext {
        use_case: UseCaseContext {
            call: CallContext {
                correlation_id: StandardScalars.identity(identity("inv-original")).unwrap(),
                deadline: None,
                budget: c::Budget {
                    limits: Default::default(),
                },
            },
            auth: HandleIssuer::create().issue_authorization(()),
            actor: c::ActorScope {
                actor: StandardScalars.identity(identity("actor")).unwrap(),
                principal: StandardScalars.identity(identity("principal")).unwrap(),
                issuer: StandardScalars.identity(identity("issuer")).unwrap(),
                audience: "fixture".into(),
                policy,
                policy_revision: StandardScalars.revision("policy-original".into()).unwrap(),
            },
        },
        request_id: StandardScalars.identity("req-original".into()).unwrap(),
        operation_id: StandardScalars.identity("op-original".into()).unwrap(),
        meaning_digest: StandardScalars
            .digest(
                StandardScalars.name("fixture/meaning/1".into()).unwrap(),
                c::DigestAlgorithm::Sha256,
                [1; 32],
            )
            .unwrap(),
    }
}
fn limits() -> EnvironmentLimits {
    EnvironmentLimits {
        max_name_bytes: 1024,
        max_bindings: 8,
    }
}
fn observed(bindings: &[&str]) -> EnvironmentObservation {
    EnvironmentObservation {
        record: EnvironmentRecord {
            kind: EnvironmentRecordKind::EnvironmentRecord,
            format_revision: FormatRevisionOne(1),
            id: OpaqueId("env-original".into()),
            state: EnvironmentState::Active {
                name: "team/Preview-42".into(),
                binding_ids: bindings
                    .iter()
                    .map(|value| OpaqueId((*value).into()))
                    .collect(),
            },
        },
        revision: Revision("env-r7".into()),
        payload: reference(),
        name_index: EnvironmentNameIndexRecord {
            kind: EnvironmentNameKind::EnvironmentName,
            format_version: 1,
            name: "team/Preview-42".into(),
            environment_id: OpaqueId("env-original".into()),
            state: UniqueIndexState::Bound {},
        },
        name_index_revision: Revision("name-r3".into()),
    }
}
fn removal() -> RemovalPayload {
    RemovalPayload {
        previous: reference(),
        request_id: OpaqueId("req-original".into()),
        operation_id: OpaqueId("op-original".into()),
        evidence_refs: vec![reference()],
    }
}
fn success(value: Result<EnvironmentChange, EnvironmentChangeFailure>) -> EnvironmentChange {
    value.unwrap_or_else(|_| panic!("expected environment change"))
}
#[test]
fn names_preserve_arbitrary_unicode_case_and_path_like_text_without_normalization() {
    let names = [
        "customer/Preview #42",
        "../production",
        "蓝图-任意",
        "é",
        "e\u{301}",
        "PROD",
        "prod",
    ];
    for name in names {
        let change = success(create(
            StandardScalars.identity("env-new".into()).unwrap(),
            name.into(),
            None,
            &limits(),
        ));
        assert_eq!(change.names[0].record.name, name);
        assert_eq!(change.names[0].expected, ExpectedRevision::Absent {});
        assert_eq!(change.expected, Some(ExpectedRevision::Absent {}));
        let EnvironmentState::Active {
            name: actual,
            binding_ids,
        } = change.result.state
        else {
            panic!("not active")
        };
        assert_eq!(actual, name);
        assert!(binding_ids.is_empty());
    }
    assert_eq!(
        names
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        names.len()
    );
}
#[test]
fn rename_fences_entity_and_original_name_and_preserves_binding_identity() {
    let changed = success(rename(
        observed(&["binding-original"]),
        Revision("env-r7".into()),
        "tenant/Release-Candidate".into(),
        None,
        &context(),
        &limits(),
    ));
    assert_eq!(changed.reads.len(), 2);
    assert_eq!(
        changed.reads[0].expected,
        ExpectedRevision::Exact {
            revision: Revision("env-r7".into())
        }
    );
    assert_eq!(
        changed.reads[1].expected,
        ExpectedRevision::Exact {
            revision: Revision("name-r3".into())
        }
    );
    assert_eq!(changed.names.len(), 2);
    assert!(
        matches!(&changed.names[0].record.state, UniqueIndexState::Released { operation_id } if operation_id.0 == "op-original")
    );
    assert_eq!(changed.names[1].record.name, "tenant/Release-Candidate");
    let EnvironmentState::Active { binding_ids, .. } = changed.result.state else {
        panic!("not active")
    };
    assert_eq!(binding_ids, [OpaqueId("binding-original".into())]);
    let unchanged = success(rename(
        observed(&[]),
        Revision("env-r7".into()),
        "team/Preview-42".into(),
        None,
        &context(),
        &limits(),
    ));
    assert!(unchanged.expected.is_none());
    assert!(unchanged.names.is_empty());
    assert_eq!(unchanged.reads.len(), 2);
}
#[test]
fn released_names_require_their_original_revision_and_bound_names_are_never_taken_over() {
    for released in [false, true] {
        let previous = NameObservation {
            record: EnvironmentNameIndexRecord {
                kind: EnvironmentNameKind::EnvironmentName,
                format_version: 1,
                name: "customer-a".into(),
                environment_id: OpaqueId("old-owner".into()),
                state: if released {
                    UniqueIndexState::Released {
                        operation_id: OpaqueId("old-release".into()),
                    }
                } else {
                    UniqueIndexState::Bound {}
                },
            },
            revision: Revision("release-r9".into()),
        };
        let result = create(
            StandardScalars.identity("env-new".into()).unwrap(),
            "customer-a".into(),
            Some(previous),
            &limits(),
        );
        if released {
            let change = success(result);
            assert_eq!(
                change.names[0].expected,
                ExpectedRevision::Exact {
                    revision: Revision("release-r9".into())
                }
            );
            assert_eq!(change.names[0].record.environment_id.0, "env-new");
        } else {
            assert!(
                matches!(result, Err(EnvironmentChangeFailure::NameInUse { original }) if original.record.environment_id.0 == "old-owner")
            );
        }
    }
}
#[test]
fn removal_keeps_original_receipt_identity_and_never_cascades_active_bindings() {
    assert!(
        matches!(remove(observed(&["active-binding"]), Revision("env-r7".into()), removal(), &context(), &limits()), Err(EnvironmentChangeFailure::ActiveBindings { binding_ids }) if binding_ids[0].0 == "active-binding")
    );
    let expected = removal();
    let change = success(remove(
        observed(&[]),
        Revision("env-r7".into()),
        expected.clone(),
        &context(),
        &limits(),
    ));
    assert!(
        matches!(change.result.state, EnvironmentState::Removed { removal } if removal == expected)
    );
    assert_eq!(change.names.len(), 1);
    assert_eq!(change.reads.len(), 2);
    let mut foreign = removal();
    foreign.request_id.0 = "foreign-request".into();
    assert!(matches!(
        remove(
            observed(&[]),
            Revision("env-r7".into()),
            foreign,
            &context(),
            &limits()
        ),
        Err(EnvironmentChangeFailure::InvalidRemoval)
    ));
}
#[test]
fn stale_revisions_wrong_index_ownership_and_utf8_budgets_fail_before_draft_writes() {
    assert!(
        matches!(rename(observed(&[]), Revision("stale".into()), "next".into(), None, &context(), &limits()), Err(EnvironmentChangeFailure::RevisionConflict { expected, observed }) if expected.0 == "stale" && observed.0 == "env-r7")
    );
    let mut original = observed(&[]);
    original.name_index.environment_id.0 = "foreign-env".into();
    assert!(matches!(
        rename(
            original,
            Revision("env-r7".into()),
            "next".into(),
            None,
            &context(),
            &limits()
        ),
        Err(EnvironmentChangeFailure::InvalidObservation)
    ));
    let limit = EnvironmentLimits {
        max_name_bytes: 8,
        max_bindings: 1,
    };
    assert!(matches!(
        create(
            StandardScalars.identity("env-new".into()).unwrap(),
            "汉字界".into(),
            None,
            &limit
        ),
        Err(EnvironmentChangeFailure::BudgetExceeded)
    ));
    for name in ["", "embedded\0name"] {
        assert!(matches!(
            create(
                StandardScalars.identity("env-new".into()).unwrap(),
                name.into(),
                None,
                &limits()
            ),
            Err(EnvironmentChangeFailure::InvalidName)
        ));
    }
}
