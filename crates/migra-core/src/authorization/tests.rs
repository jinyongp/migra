use super::*;
fn artifact() -> ArtifactRef {
    ArtifactRef {
        kind: StandardScalars.name("migra.data".into()).unwrap(),
        format_revision: StandardScalars.positive_int(1).unwrap(),
        digest: StandardScalars
            .digest(
                StandardScalars
                    .name("migra/data/1/jcs-rfc8785-v1".into())
                    .unwrap(),
                DigestAlgorithm::Sha256,
                [0; 32],
            )
            .unwrap(),
        byte_length: 1,
    }
}
fn time(value: &str) -> Timestamp {
    StandardScalars.timestamp(value.into()).unwrap()
}
fn project(value: &str) -> AuthorizationScope {
    AuthorizationScope::Project {
        project_id: StandardScalars.identity(value.into()).unwrap(),
    }
}
fn stamp() -> ObservationStamp {
    ObservationStamp {
        observed_at: time("2026-11-04T00:00:00Z"),
        evidence: vec![artifact()],
    }
}
fn rule(effect: RuleEffect, actions: Vec<AuthorizationAction>) -> AuthorizationRule {
    AuthorizationRule {
        effect,
        principal: StandardScalars.identity("principal/a".into()).unwrap(),
        actions,
        scope: project("project/a"),
        valid_from: None,
        valid_until: None,
    }
}
fn snapshot() -> AuthorizationSnapshot {
    AuthorizationSnapshot {
        actor: ActorScope {
            actor: StandardScalars.identity("actor/a".into()).unwrap(),
            principal: StandardScalars.identity("principal/a".into()).unwrap(),
            issuer: StandardScalars.identity("issuer/a".into()).unwrap(),
            audience: "migra".into(),
            policy: artifact(),
            policy_revision: StandardScalars.revision("policy-7".into()).unwrap(),
        },
        scope: project("project/a"),
        actions: vec![AuthorizationAction::Read],
        rules: vec![rule(RuleEffect::Permit, vec![AuthorizationAction::Read])],
        trust: CheckResult::Satisfied { stamp: stamp() },
        revocation: CheckResult::Satisfied { stamp: stamp() },
        revocation_revision: StandardScalars.revision("revocations-3".into()).unwrap(),
        evaluated_at: time("2026-11-04T00:00:00Z"),
        source_policy: artifact(),
        stamp: stamp(),
    }
}
struct FixedEvidence;
impl AuthorizationEvidenceVerifier for FixedEvidence {
    fn verify(&self, snapshot: &AuthorizationSnapshot) -> Result<(), Diagnostics> {
        // Test authority owns these exact admitted facts; this is not a
        // production authentication/cryptographic verification claim.
        if snapshot.actor.issuer.as_str() != "issuer/a"
            || snapshot.actor.principal.as_str() != "principal/a"
            || snapshot.actor.audience != "migra"
            || snapshot.source_policy != artifact()
            || snapshot.actor.policy_revision.as_str() != "policy-7"
            || snapshot.revocation_revision.as_str() != "revocations-3"
        {
            return Err(invalid(
                "The snapshot does not belong to the fixed authenticated evidence.",
            ));
        }
        Ok(())
    }
}
fn evaluator() -> StandardAuthorizationSemantics<FixedEvidence> {
    StandardAuthorizationSemantics::new(
        FixedEvidence,
        AuthorizationLimits {
            max_rules: 8,
            max_actions: 8,
            max_evidence: 8,
        },
    )
}
fn permit(value: &AuthorizationVerdict) -> bool {
    matches!(value, AuthorizationVerdict::Permit { .. })
}
#[test]
fn initialization_authority_binds_host_and_source_before_project_identity_exists() {
    let engine = evaluator();
    let mut input = snapshot();
    let scope = AuthorizationScope::ProjectInitialization {
        host_id: StandardScalars.identity("host/a".into()).unwrap(),
        source_root: StandardScalars.identity("source/a".into()).unwrap(),
    };
    input.scope = scope.clone();
    input.actions = vec![AuthorizationAction::Management {
        operation: ManagementAction::CreateProject,
    }];
    input.rules[0].scope = scope;
    input.rules[0].actions = input.actions.clone();
    let checked = engine
        .validate_authorization_snapshot(input.clone())
        .unwrap();
    assert!(permit(&engine.evaluate_authorization(&checked)));
    for scope in [
        AuthorizationScope::ProjectInitialization {
            host_id: StandardScalars.identity("host/b".into()).unwrap(),
            source_root: StandardScalars.identity("source/a".into()).unwrap(),
        },
        AuthorizationScope::ProjectInitialization {
            host_id: StandardScalars.identity("host/a".into()).unwrap(),
            source_root: StandardScalars.identity("source/b".into()).unwrap(),
        },
        project("proposed-project-is-not-the-initialization-authority"),
    ] {
        let mut foreign = input.clone();
        foreign.scope = scope;
        let checked = engine.validate_authorization_snapshot(foreign).unwrap();
        assert!(matches!(
            engine.evaluate_authorization(&checked),
            AuthorizationVerdict::Deny { .. }
        ));
    }
    input.actions.push(AuthorizationAction::Dispatch);
    let checked = engine.validate_authorization_snapshot(input).unwrap();
    assert!(matches!(
        engine.evaluate_authorization(&checked),
        AuthorizationVerdict::Deny { .. }
    ));
}
#[test]
fn every_action_requires_a_current_exact_scope_permit_and_explicit_deny_wins() {
    let engine = evaluator();
    let mut input = snapshot();
    let checked = engine
        .validate_authorization_snapshot(input.clone())
        .unwrap();
    assert!(permit(&engine.evaluate_authorization(&checked)));
    input.actions.push(AuthorizationAction::Dispatch);
    let checked = engine
        .validate_authorization_snapshot(input.clone())
        .unwrap();
    assert!(matches!(
        engine.evaluate_authorization(&checked),
        AuthorizationVerdict::Deny { .. }
    ));
    input.rules.push(rule(
        RuleEffect::Permit,
        vec![AuthorizationAction::Dispatch],
    ));
    let checked = engine
        .validate_authorization_snapshot(input.clone())
        .unwrap();
    assert!(permit(&engine.evaluate_authorization(&checked)));
    input
        .rules
        .insert(0, rule(RuleEffect::Deny, vec![AuthorizationAction::Read]));
    let checked = engine.validate_authorization_snapshot(input).unwrap();
    assert!(matches!(
        engine.evaluate_authorization(&checked),
        AuthorizationVerdict::Deny { .. }
    ));
}
#[test]
fn labels_other_principals_and_scope_prefixes_never_grant_permission() {
    let engine = evaluator();
    for wrong_principal in [false, true] {
        let mut input = snapshot();
        if wrong_principal {
            input.rules[0].principal = StandardScalars.identity("principal/other".into()).unwrap();
        } else {
            input.rules[0].scope = project("project");
        }
        let checked = engine.validate_authorization_snapshot(input).unwrap();
        assert!(matches!(
            engine.evaluate_authorization(&checked),
            AuthorizationVerdict::Deny { .. }
        ));
    }
    let mut forged = snapshot();
    forged.actor.issuer = StandardScalars.identity("issuer/forged".into()).unwrap();
    assert!(engine.validate_authorization_snapshot(forged).is_err());
    let mut stale = snapshot();
    stale.revocation_revision = StandardScalars.revision("revocations-2".into()).unwrap();
    assert!(engine.validate_authorization_snapshot(stale).is_err());
}
#[test]
fn fractional_utc_intervals_use_instants_and_expiry_is_exclusive() {
    let engine = evaluator();
    let mut input = snapshot();
    input.evaluated_at = time("2026-11-04T00:00:00.1Z");
    input.stamp.observed_at = input.evaluated_at.clone();
    input.rules[0].valid_from = Some(time("2026-11-04T00:00:00Z"));
    input.rules[0].valid_until = Some(time("2026-11-04T00:00:00.10Z"));
    let checked = engine
        .validate_authorization_snapshot(input.clone())
        .unwrap();
    assert!(matches!(
        engine.evaluate_authorization(&checked),
        AuthorizationVerdict::Deny { .. }
    ));
    input.rules[0].valid_until = Some(time("2026-11-04T00:00:00.11Z"));
    let checked = engine.validate_authorization_snapshot(input).unwrap();
    assert!(permit(&engine.evaluate_authorization(&checked)));
    let mut equivalent = snapshot();
    equivalent.stamp.observed_at = time("2026-11-04T00:00:00.000Z");
    assert!(engine.validate_authorization_snapshot(equivalent).is_ok());
}
#[test]
fn unknown_or_unchecked_trust_and_revocation_are_never_promoted_to_permits() {
    let engine = evaluator();
    for trust in [false, true] {
        let mut input = snapshot();
        if trust {
            input.trust = CheckResult::Unknown {
                stamp: stamp(),
                diagnostics: vec![],
            };
        } else {
            input.revocation = CheckResult::NotChecked {
                diagnostics: vec![],
            };
        }
        let checked = engine.validate_authorization_snapshot(input).unwrap();
        assert!(
            matches!(engine.evaluate_authorization(&checked), AuthorizationVerdict::Unknown { diagnostics } if !diagnostics.is_empty())
        );
    }
    let mut revoked = snapshot();
    revoked.revocation = CheckResult::Unsatisfied {
        stamp: stamp(),
        diagnostics: vec![],
    };
    let checked = engine.validate_authorization_snapshot(revoked).unwrap();
    assert!(matches!(
        engine.evaluate_authorization(&checked),
        AuthorizationVerdict::Deny { .. }
    ));
}
#[test]
fn malformed_and_over_budget_snapshots_cannot_acquire_a_validation_proof() {
    let engine = evaluator();
    let mut duplicate = snapshot();
    duplicate.actions.push(AuthorizationAction::Read);
    assert!(engine.validate_authorization_snapshot(duplicate).is_err());
    let mut empty = snapshot();
    empty.actions.clear();
    assert!(engine.validate_authorization_snapshot(empty).is_err());
    let mut unbounded = snapshot();
    unbounded.rules = (0..9)
        .map(|_| rule(RuleEffect::Permit, vec![AuthorizationAction::Read]))
        .collect();
    assert!(engine.validate_authorization_snapshot(unbounded).is_err());
    let mut future = snapshot();
    future.stamp.observed_at = time("2026-11-04T00:00:01Z");
    assert!(engine.validate_authorization_snapshot(future).is_err());
    let mut missing = snapshot();
    missing.stamp.evidence.clear();
    assert!(engine.validate_authorization_snapshot(missing).is_err());
}
