//! Permission evaluation over an authenticated, provenance-checked snapshot.
//! No clock, policy file, network, identity discovery or default allow exists.
use crate::*;
use std::{cmp::Ordering, collections::BTreeMap};

#[cfg(test)]
#[path = "authorization/tests.rs"]
mod tests;

/// Explicit trusted composition, parallel to FixedDataValidator. Verify actual
/// authenticated actor, exact policy/issuer/audience, current revision and the
/// provenance/freshness of trust/revocation observations in fixed memory. A
/// caller-authored Satisfied DTO or matching principal string is never proof.
/// Unknown observations may be authentic; evaluation still cannot permit them.
pub trait AuthorizationEvidenceVerifier {
    fn verify(&self, snapshot: &AuthorizationSnapshot) -> Result<(), Diagnostics>;
}
pub struct AuthorizationLimits {
    pub max_rules: usize,
    pub max_actions: usize,
    pub max_evidence: usize,
}
pub struct StandardAuthorizationSemantics<V> {
    verifier: V,
    limits: AuthorizationLimits,
}
impl<V> StandardAuthorizationSemantics<V> {
    pub fn new(verifier: V, limits: AuthorizationLimits) -> Self {
        Self { verifier, limits }
    }
}
fn diagnostics(code: &str, message: &str) -> Diagnostics {
    vec![Diagnostic {
        code: StandardScalars
            .name(code.into())
            .expect("fixed diagnostic code"),
        severity: Severity::Error,
        message: message.into(),
        path: Location::None,
        related: vec![],
        redacted_details: BTreeMap::new(),
    }]
}
fn invalid(message: &str) -> Diagnostics {
    diagnostics("migra.input.invalid_value", message)
}
fn denied(message: &str) -> AuthorizationVerdict {
    AuthorizationVerdict::Deny {
        diagnostics: diagnostics("migra.authority.denied", message),
    }
}
fn compare_time(left: &Timestamp, right: &Timestamp) -> Ordering {
    let left = left.as_str();
    let right = right.as_str();
    let main = left[..19].cmp(&right[..19]);
    if main != Ordering::Equal {
        return main;
    }
    fn fraction(value: &str) -> &str {
        if value.as_bytes().get(19) == Some(&b'.') {
            &value[20..value.len() - 1]
        } else {
            ""
        }
    }
    let left = fraction(left).as_bytes();
    let right = fraction(right).as_bytes();
    for index in 0..left.len().max(right.len()) {
        let order = left
            .get(index)
            .copied()
            .unwrap_or(b'0')
            .cmp(&right.get(index).copied().unwrap_or(b'0'));
        if order != Ordering::Equal {
            return order;
        }
    }
    Ordering::Equal
}
fn unique_actions(actions: &[AuthorizationAction]) -> bool {
    actions
        .iter()
        .enumerate()
        .all(|(index, action)| !actions[..index].contains(action))
}
fn stamp_valid(stamp: &ObservationStamp, evaluated: &Timestamp, limit: usize) -> bool {
    !stamp.evidence.is_empty()
        && stamp.evidence.len() <= limit
        && stamp.observed_at.as_str().len() <= 64
        && compare_time(&stamp.observed_at, evaluated) != Ordering::Greater
}
impl<V: AuthorizationEvidenceVerifier> AuthorizationSemantics
    for StandardAuthorizationSemantics<V>
{
    fn validate_authorization_snapshot(
        &self,
        snapshot: AuthorizationSnapshot,
    ) -> Result<Validated<AuthorizationSnapshot>, Diagnostics> {
        if self.limits.max_rules == 0
            || self.limits.max_actions == 0
            || self.limits.max_evidence == 0
            || snapshot.rules.len() > self.limits.max_rules
            || snapshot.actions.len() > self.limits.max_actions
        {
            return Err(diagnostics(
                "migra.input.budget_exceeded",
                "The authorization snapshot exceeds its explicit bounds.",
            ));
        }
        if snapshot.actions.is_empty() || !unique_actions(&snapshot.actions) {
            return Err(invalid(
                "Requested authorization actions must be nonempty and unique.",
            ));
        }
        if snapshot.actor.audience.is_empty()
            || snapshot.actor.audience.chars().any(char::is_control)
            || snapshot.actor.policy != snapshot.source_policy
            || snapshot.evaluated_at.as_str().len() > 64
            || !stamp_valid(
                &snapshot.stamp,
                &snapshot.evaluated_at,
                self.limits.max_evidence,
            )
            || compare_time(&snapshot.stamp.observed_at, &snapshot.evaluated_at) != Ordering::Equal
        {
            return Err(invalid(
                "Authorization identity, policy and observation time must agree.",
            ));
        }
        for check in [&snapshot.trust, &snapshot.revocation] {
            let stamp = match check {
                CheckResult::Satisfied { stamp }
                | CheckResult::Unsatisfied { stamp, .. }
                | CheckResult::Unknown { stamp, .. } => Some(stamp),
                CheckResult::NotChecked { .. } => None,
            };
            if stamp.is_some_and(|stamp| {
                !stamp_valid(stamp, &snapshot.evaluated_at, self.limits.max_evidence)
            }) {
                return Err(invalid(
                    "Authorization observation provenance is incomplete or from the future.",
                ));
            }
        }
        for rule in &snapshot.rules {
            if rule.actions.is_empty()
                || rule.actions.len() > self.limits.max_actions
                || !unique_actions(&rule.actions)
                || rule
                    .valid_from
                    .as_ref()
                    .is_some_and(|time| time.as_str().len() > 64)
                || rule
                    .valid_until
                    .as_ref()
                    .is_some_and(|time| time.as_str().len() > 64)
                || matches!((&rule.valid_from, &rule.valid_until), (Some(start), Some(end)) if compare_time(start, end) != Ordering::Less)
            {
                return Err(invalid(
                    "Authorization rule actions and half-open validity intervals must be valid.",
                ));
            }
        }
        self.verifier.verify(&snapshot)?;
        Ok(Validated::checked(snapshot))
    }
    fn evaluate_authorization(
        &self,
        snapshot: &Validated<AuthorizationSnapshot>,
    ) -> AuthorizationVerdict {
        let snapshot = snapshot.get();
        for check in [&snapshot.trust, &snapshot.revocation] {
            if let CheckResult::Unsatisfied {
                diagnostics: original,
                ..
            } = check
            {
                return if original.is_empty() {
                    denied("Current trust or revocation evidence denies this authorization.")
                } else {
                    AuthorizationVerdict::Deny {
                        diagnostics: original.clone(),
                    }
                };
            }
        }
        for check in [&snapshot.trust, &snapshot.revocation] {
            if let CheckResult::Unknown {
                diagnostics: original,
                ..
            }
            | CheckResult::NotChecked {
                diagnostics: original,
            } = check
            {
                return AuthorizationVerdict::Unknown {
                    diagnostics: if original.is_empty() {
                        diagnostics(
                            "migra.dependency.unavailable",
                            "Current trust or revocation evidence cannot establish authorization.",
                        )
                    } else {
                        original.clone()
                    },
                };
            }
        }
        let applicable = |rule: &&AuthorizationRule| {
            rule.principal == snapshot.actor.principal
                && rule.scope == snapshot.scope
                && rule.valid_from.as_ref().is_none_or(|time| {
                    compare_time(time, &snapshot.evaluated_at) != Ordering::Greater
                })
                && rule
                    .valid_until
                    .as_ref()
                    .is_none_or(|time| compare_time(&snapshot.evaluated_at, time) == Ordering::Less)
        };
        for action in &snapshot.actions {
            if snapshot
                .rules
                .iter()
                .filter(applicable)
                .any(|rule| rule.effect == RuleEffect::Deny && rule.actions.contains(action))
            {
                return denied(
                    "An explicit current rule denies a requested action in this exact scope.",
                );
            }
            if !snapshot
                .rules
                .iter()
                .filter(applicable)
                .any(|rule| rule.effect == RuleEffect::Permit && rule.actions.contains(action))
            {
                return denied(
                    "No current permit covers every requested action in this exact scope.",
                );
            }
        }
        AuthorizationVerdict::Permit {
            scope: Box::new(snapshot.scope.clone()),
            actions: snapshot.actions.clone(),
        }
    }
}
