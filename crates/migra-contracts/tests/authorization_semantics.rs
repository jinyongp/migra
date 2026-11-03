//! Independent examples for the authorization contract, not an authorization
//! provider. The private model consumes explicit time and normalized facts only.
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Check {
    Satisfied,
    Unsatisfied,
    Unknown,
    NotChecked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Management {
    ManageTarget,
    ManageBinding,
    MaterializeAdapter,
    IssueWaiver,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Action {
    Read,
    Dispatch,
    Observe,
    ResolveSecret,
    CompileWriter,
    InitializeAuthority,
    Manage(Management),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    Project(&'static str),
    Target {
        physical: &'static str,
        incarnation: &'static str,
        binding_revision: &'static str,
    },
    Secret {
        provider: &'static str,
        version: &'static str,
    },
    HostPackage {
        package: &'static str,
        platform: &'static str,
    },
    Program {
        executable: &'static str,
        runtime: &'static str,
    },
    Connection {
        binding: &'static str,
        profile: &'static str,
    },
    Bootstrap {
        physical: &'static str,
        intended_incarnation: &'static str,
    },
    TrustAuthority(&'static str),
    Wildcard,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Policy {
    digest: &'static str,
    revision: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuleEffect {
    Permit,
    Deny,
}

#[derive(Clone, Debug)]
struct Rule {
    effect: RuleEffect,
    principal: &'static str,
    scope: Scope,
    actions: Vec<Action>,
    valid_from: Option<u64>,
    valid_until: Option<u64>,
}

#[derive(Clone, Debug)]
struct Snapshot {
    principal: &'static str,
    scope: Scope,
    actions: Vec<Action>,
    rules: Vec<Rule>,
    trust: Check,
    revocation: Check,
    evaluated_at: u64,
    source_schema_valid: bool,
    actor_policy: Policy,
    source_policy: Policy,
    trust_evidence_policy: Policy,
    revocation_evidence_policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verdict {
    Permit,
    Deny,
    Unknown,
    InvalidSnapshot,
}

struct Case {
    id: &'static str,
    source: &'static str,
    justification: &'static str,
    input: Snapshot,
    expected: Verdict,
}

const TARGET: Scope = Scope::Target {
    physical: "physical-original",
    incarnation: "incarnation-original",
    binding_revision: "binding-rev-7",
};
const POLICY: Policy = Policy {
    digest: "policy-original",
    revision: "policy-rev-4",
};

fn base() -> Snapshot {
    Snapshot {
        principal: "authenticated-principal",
        scope: TARGET,
        actions: vec![Action::Dispatch],
        rules: vec![Rule {
            effect: RuleEffect::Permit,
            principal: "authenticated-principal",
            scope: TARGET,
            actions: vec![Action::Dispatch],
            valid_from: None,
            valid_until: None,
        }],
        trust: Check::Satisfied,
        revocation: Check::Satisfied,
        evaluated_at: 100,
        source_schema_valid: true,
        actor_policy: POLICY,
        source_policy: POLICY,
        trust_evidence_policy: POLICY,
        revocation_evidence_policy: POLICY,
    }
}

fn case(
    id: &'static str,
    source: &'static str,
    justification: &'static str,
    expected: Verdict,
    edit: impl FnOnce(&mut Snapshot),
) -> Case {
    let mut input = base();
    edit(&mut input);
    Case {
        id,
        source,
        justification,
        input,
        expected,
    }
}

fn cases() -> Vec<Case> {
    use Verdict as V;
    vec![
        case(
            "AZ-01",
            "execution-ports-v1:2/explicit-permit",
            "An exact current permit with satisfied trust and revocation permits the requested action.",
            V::Permit,
            |_| {},
        ),
        case(
            "AZ-02",
            "execution-ports-v1:2/trust",
            "Unsatisfied trust denies even when a matching permit exists.",
            V::Deny,
            |s| s.trust = Check::Unsatisfied,
        ),
        case(
            "AZ-03",
            "execution-ports-v1:2/revocation",
            "Known revocation denies even when a matching permit exists.",
            V::Deny,
            |s| s.revocation = Check::Unsatisfied,
        ),
        case(
            "AZ-04",
            "execution-ports-v1:2/trust",
            "Unknown trust cannot be treated as an allow decision.",
            V::Unknown,
            |s| s.trust = Check::Unknown,
        ),
        case(
            "AZ-05",
            "execution-ports-v1:2/trust",
            "Unchecked trust remains unknown rather than satisfied.",
            V::Unknown,
            |s| s.trust = Check::NotChecked,
        ),
        case(
            "AZ-06",
            "execution-ports-v1:2/revocation",
            "Unknown revocation cannot be treated as an allow decision.",
            V::Unknown,
            |s| s.revocation = Check::Unknown,
        ),
        case(
            "AZ-07",
            "execution-ports-v1:2/revocation",
            "Unchecked revocation remains unknown rather than satisfied.",
            V::Unknown,
            |s| s.revocation = Check::NotChecked,
        ),
        case(
            "AZ-08",
            "execution-ports-v1:2/trust",
            "Known revocation denies even if the independent trust check is unknown.",
            V::Deny,
            |s| {
                s.trust = Check::Unknown;
                s.revocation = Check::Unsatisfied;
            },
        ),
        case(
            "AZ-09",
            "execution-ports-v1:2/principal",
            "A rule for another principal cannot authorize this authenticated actor.",
            V::Deny,
            |s| s.rules[0].principal = "another-principal",
        ),
        case(
            "AZ-10",
            "execution-ports-v1:2/scope",
            "A different physical target is a different authorization scope.",
            V::Deny,
            |s| {
                s.rules[0].scope = Scope::Target {
                    physical: "other-physical",
                    incarnation: "incarnation-original",
                    binding_revision: "binding-rev-7",
                }
            },
        ),
        case(
            "AZ-11",
            "execution-ports-v1:2/scope",
            "Reused database names do not make different target incarnations equivalent.",
            V::Deny,
            |s| {
                s.rules[0].scope = Scope::Target {
                    physical: "physical-original",
                    incarnation: "other-incarnation",
                    binding_revision: "binding-rev-7",
                }
            },
        ),
        case(
            "AZ-12",
            "execution-ports-v1:2/scope",
            "A grant for an older binding revision does not silently authorize a changed binding.",
            V::Deny,
            |s| {
                s.rules[0].scope = Scope::Target {
                    physical: "physical-original",
                    incarnation: "incarnation-original",
                    binding_revision: "binding-rev-6",
                }
            },
        ),
        case(
            "AZ-13",
            "execution-ports-v1:2/actions",
            "Read permission does not imply dispatch permission in the same scope.",
            V::Deny,
            |s| s.rules[0].actions = vec![Action::Read],
        ),
        case(
            "AZ-14",
            "execution-ports-v1:2/actions",
            "Every requested action needs an explicit permit; a subset is insufficient.",
            V::Deny,
            |s| s.actions.push(Action::Observe),
        ),
        case(
            "AZ-15",
            "execution-ports-v1:2/actions",
            "Separate matching permits may cover every requested action.",
            V::Permit,
            |s| {
                s.actions.push(Action::Observe);
                let mut rule = s.rules[0].clone();
                rule.actions = vec![Action::Observe];
                s.rules.push(rule);
            },
        ),
        case(
            "AZ-16",
            "execution-ports-v1:2/deny-precedence",
            "A deny for any requested action overrides matching permits.",
            V::Deny,
            |s| {
                s.actions.push(Action::Observe);
                s.rules[0].actions.push(Action::Observe);
                let mut deny = s.rules[0].clone();
                deny.effect = RuleEffect::Deny;
                deny.actions = vec![Action::Observe];
                s.rules.push(deny);
            },
        ),
        case(
            "AZ-17",
            "execution-ports-v1:2/deny-precedence",
            "An unrelated principal's deny rule cannot deny this principal's exact permit.",
            V::Permit,
            |s| {
                let mut deny = s.rules[0].clone();
                deny.effect = RuleEffect::Deny;
                deny.principal = "another-principal";
                s.rules.push(deny);
            },
        ),
        case(
            "AZ-18",
            "execution-ports-v1:2/deny-precedence",
            "A deny in an unrelated scope is not an applicable rule.",
            V::Permit,
            |s| {
                let mut deny = s.rules[0].clone();
                deny.effect = RuleEffect::Deny;
                deny.scope = Scope::Project("other-project");
                s.rules.push(deny);
            },
        ),
        case(
            "AZ-19",
            "execution-ports-v1:2/time",
            "valid_from includes its exact starting instant.",
            V::Permit,
            |s| s.rules[0].valid_from = Some(100),
        ),
        case(
            "AZ-20",
            "execution-ports-v1:2/time",
            "A future permit is not applicable yet.",
            V::Deny,
            |s| s.rules[0].valid_from = Some(101),
        ),
        case(
            "AZ-21",
            "execution-ports-v1:2/time",
            "valid_until excludes its exact ending instant.",
            V::Deny,
            |s| s.rules[0].valid_until = Some(100),
        ),
        case(
            "AZ-22",
            "execution-ports-v1:2/time",
            "A permit immediately before its exclusive endpoint is applicable.",
            V::Permit,
            |s| s.rules[0].valid_until = Some(101),
        ),
        case(
            "AZ-23",
            "execution-ports-v1:2/validation",
            "An empty validity interval is malformed, not an implicit permit.",
            V::InvalidSnapshot,
            |s| {
                s.rules[0].valid_from = Some(100);
                s.rules[0].valid_until = Some(100);
            },
        ),
        case(
            "AZ-24",
            "execution-ports-v1:2/validation",
            "A reversed validity interval must be rejected before evaluation.",
            V::InvalidSnapshot,
            |s| {
                s.rules[0].valid_from = Some(101);
                s.rules[0].valid_until = Some(100);
            },
        ),
        case(
            "AZ-25",
            "execution-ports-v1:2/validation",
            "Schema-invalid policy input cannot enter the pure evaluator.",
            V::InvalidSnapshot,
            |s| s.source_schema_valid = false,
        ),
        case(
            "AZ-26",
            "execution-ports-v1:2/provenance",
            "Snapshot source policy must be the policy linked to the authenticated actor.",
            V::InvalidSnapshot,
            |s| s.source_policy.digest = "unrelated-policy",
        ),
        case(
            "AZ-27",
            "execution-ports-v1:2/provenance",
            "The same policy name with another revision is not the actor's policy snapshot.",
            V::InvalidSnapshot,
            |s| s.source_policy.revision = "policy-rev-5",
        ),
        case(
            "AZ-28",
            "execution-ports-v1:2/provenance",
            "Trust evidence for another policy cannot satisfy this policy's trust check.",
            V::InvalidSnapshot,
            |s| s.trust_evidence_policy.digest = "unrelated-policy",
        ),
        case(
            "AZ-29",
            "execution-ports-v1:2/provenance",
            "Revocation evidence must refer to the same policy snapshot.",
            V::InvalidSnapshot,
            |s| s.revocation_evidence_policy.revision = "policy-rev-3",
        ),
        case(
            "AZ-30",
            "execution-ports-v1:2/validation",
            "An empty requested action set cannot vacuously authorize a protected operation.",
            V::InvalidSnapshot,
            |s| s.actions.clear(),
        ),
        case(
            "AZ-31",
            "execution-ports-v1:2/validation",
            "Duplicate requested actions are invalid normalized input.",
            V::InvalidSnapshot,
            |s| s.actions.push(Action::Dispatch),
        ),
        case(
            "AZ-32",
            "execution-ports-v1:2/validation",
            "A rule with an empty action set is malformed.",
            V::InvalidSnapshot,
            |s| s.rules[0].actions.clear(),
        ),
        case(
            "AZ-33",
            "execution-ports-v1:2/validation",
            "Duplicate rule actions are invalid normalized input.",
            V::InvalidSnapshot,
            |s| s.rules[0].actions.push(Action::Dispatch),
        ),
        case(
            "AZ-34",
            "execution-ports-v1:2/validation",
            "Uninterpreted wildcard policy selectors cannot pass as normalized exact rules.",
            V::InvalidSnapshot,
            |s| s.rules[0].scope = Scope::Wildcard,
        ),
        case(
            "AZ-35",
            "execution-ports-v1:2/validation",
            "A requested wildcard scope is not an exact protected resource.",
            V::InvalidSnapshot,
            |s| s.scope = Scope::Wildcard,
        ),
        case(
            "AZ-36",
            "execution-ports-v1:2/validation",
            "A missing principal is invalid input, rather than an anonymous allow rule.",
            V::InvalidSnapshot,
            |s| s.rules[0].principal = "",
        ),
        case(
            "AZ-37",
            "execution-ports-v1:2/explicit-permit",
            "A valid empty rule set denies by default.",
            V::Deny,
            |s| s.rules.clear(),
        ),
        case(
            "AZ-38",
            "execution-ports-v1:2/no-escalation",
            "A project grant cannot expand to target dispatch authority.",
            V::Deny,
            |s| s.rules[0].scope = Scope::Project("project-original"),
        ),
        case(
            "AZ-39",
            "execution-ports-v1:2/no-escalation",
            "Project permission cannot expand to a secret provider scope.",
            V::Deny,
            |s| {
                s.scope = Scope::Secret {
                    provider: "provider-original",
                    version: "version-original",
                };
                s.actions = vec![Action::ResolveSecret];
                s.rules[0].scope = Scope::Project("project-original");
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-40",
            "execution-ports-v1:2/no-escalation",
            "Project permission cannot materialize an unrelated host package.",
            V::Deny,
            |s| {
                s.scope = Scope::HostPackage {
                    package: "package-original",
                    platform: "platform-original",
                };
                s.actions = vec![Action::Manage(Management::MaterializeAdapter)];
                s.rules[0].scope = Scope::Project("project-original");
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-41",
            "execution-ports-v1:2/no-escalation",
            "Read in an exact project does not imply management write in that project.",
            V::Deny,
            |s| {
                s.scope = Scope::Project("project-original");
                s.rules[0].scope = s.scope;
                s.actions = vec![Action::Manage(Management::ManageTarget)];
                s.rules[0].actions = vec![Action::Read];
            },
        ),
        case(
            "AZ-42",
            "execution-ports-v1:2/actions",
            "Nested management operations are distinct, even in the same project.",
            V::Deny,
            |s| {
                s.scope = Scope::Project("project-original");
                s.rules[0].scope = s.scope;
                s.actions = vec![Action::Manage(Management::ManageBinding)];
                s.rules[0].actions = vec![Action::Manage(Management::ManageTarget)];
            },
        ),
        case(
            "AZ-43",
            "execution-ports-v1:2/scope",
            "Host package authorization is exact to the selected platform as well as package bytes.",
            V::Deny,
            |s| {
                s.scope = Scope::HostPackage {
                    package: "package-original",
                    platform: "platform-original",
                };
                s.rules[0].scope = Scope::HostPackage {
                    package: "package-original",
                    platform: "other-platform",
                };
                s.actions = vec![Action::Manage(Management::MaterializeAdapter)];
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-44",
            "execution-ports-v1:2/scope",
            "A secret grant cannot select another semantic version.",
            V::Deny,
            |s| {
                s.scope = Scope::Secret {
                    provider: "provider-original",
                    version: "version-original",
                };
                s.rules[0].scope = Scope::Secret {
                    provider: "provider-original",
                    version: "other-version",
                };
                s.actions = vec![Action::ResolveSecret];
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-45",
            "execution-ports-v1:2/scope",
            "A program grant does not select a different runtime closure for the same executable.",
            V::Deny,
            |s| {
                s.scope = Scope::Program {
                    executable: "program-original",
                    runtime: "runtime-original",
                };
                s.rules[0].scope = Scope::Program {
                    executable: "program-original",
                    runtime: "other-runtime",
                };
                s.actions = vec![Action::CompileWriter];
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-46",
            "execution-ports-v1:2/connection",
            "An unresolved connection grant remains exact to its registered binding.",
            V::Deny,
            |s| {
                s.scope = Scope::Connection {
                    binding: "binding-original",
                    profile: "profile-original",
                };
                s.rules[0].scope = Scope::Connection {
                    binding: "other-binding",
                    profile: "profile-original",
                };
                s.actions = vec![Action::Read];
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-47",
            "execution-ports-v1:2/connection",
            "An unresolved connection grant cannot silently change its profile.",
            V::Deny,
            |s| {
                s.scope = Scope::Connection {
                    binding: "binding-original",
                    profile: "profile-original",
                };
                s.rules[0].scope = Scope::Connection {
                    binding: "binding-original",
                    profile: "other-profile",
                };
                s.actions = vec![Action::Read];
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-48",
            "execution-ports-v1:2/bootstrap",
            "Bootstrap permission is exact to the intended incarnation and does not claim an existing one.",
            V::Deny,
            |s| {
                s.scope = Scope::Bootstrap {
                    physical: "physical-original",
                    intended_incarnation: "intended-original",
                };
                s.rules[0].scope = Scope::Bootstrap {
                    physical: "physical-original",
                    intended_incarnation: "other-intended",
                };
                s.actions = vec![Action::InitializeAuthority];
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-49",
            "execution-ports-v1:2/scope",
            "A waiver grant for one independent authority cannot issue waivers from another authority.",
            V::Deny,
            |s| {
                s.scope = Scope::TrustAuthority("authority-original");
                s.rules[0].scope = Scope::TrustAuthority("other-authority");
                s.actions = vec![Action::Manage(Management::IssueWaiver)];
                s.rules[0].actions = s.actions.clone();
            },
        ),
        case(
            "AZ-50",
            "execution-ports-v1:2/time",
            "An expired deny does not override a currently applicable exact permit.",
            V::Permit,
            |s| {
                let mut deny = s.rules[0].clone();
                deny.effect = RuleEffect::Deny;
                deny.valid_until = Some(100);
                s.rules.push(deny);
            },
        ),
        case(
            "AZ-51",
            "execution-ports-v1:2/time",
            "A future deny does not apply before its inclusive start.",
            V::Permit,
            |s| {
                let mut deny = s.rules[0].clone();
                deny.effect = RuleEffect::Deny;
                deny.valid_from = Some(101);
                s.rules.push(deny);
            },
        ),
    ]
}

fn scope_valid(scope: Scope) -> bool {
    match scope {
        Scope::Project(value) | Scope::TrustAuthority(value) => !value.is_empty(),
        Scope::Target {
            physical,
            incarnation,
            binding_revision,
        } => !physical.is_empty() && !incarnation.is_empty() && !binding_revision.is_empty(),
        Scope::Secret { provider, version } => !provider.is_empty() && !version.is_empty(),
        Scope::HostPackage { package, platform } => !package.is_empty() && !platform.is_empty(),
        Scope::Program {
            executable,
            runtime,
        } => !executable.is_empty() && !runtime.is_empty(),
        Scope::Connection { binding, profile } => !binding.is_empty() && !profile.is_empty(),
        Scope::Bootstrap {
            physical,
            intended_incarnation,
        } => !physical.is_empty() && !intended_incarnation.is_empty(),
        Scope::Wildcard => false,
    }
}

fn unique_nonempty(actions: &[Action]) -> bool {
    !actions.is_empty() && actions.iter().collect::<BTreeSet<_>>().len() == actions.len()
}

// The only evaluator in this file is a private fixture oracle. A production
// AuthorizationSemantics implementation is deliberately not supplied.
fn reference(snapshot: &Snapshot) -> Verdict {
    if !snapshot.source_schema_valid || snapshot.principal.is_empty()
        || !scope_valid(snapshot.scope) || !unique_nonempty(&snapshot.actions)
        || snapshot.actor_policy != snapshot.source_policy
        || snapshot.source_policy != snapshot.trust_evidence_policy
        || snapshot.source_policy != snapshot.revocation_evidence_policy
        || snapshot.rules.iter().any(|rule| {
            rule.principal.is_empty() || !scope_valid(rule.scope) || !unique_nonempty(&rule.actions)
                || matches!((rule.valid_from, rule.valid_until), (Some(from), Some(until)) if from >= until)
        })
    {
        return Verdict::InvalidSnapshot;
    }
    if snapshot.trust == Check::Unsatisfied || snapshot.revocation == Check::Unsatisfied {
        return Verdict::Deny;
    }
    if snapshot.trust != Check::Satisfied || snapshot.revocation != Check::Satisfied {
        return Verdict::Unknown;
    }
    let applicable: Vec<_> = snapshot
        .rules
        .iter()
        .filter(|rule| {
            rule.principal == snapshot.principal
                && rule.scope == snapshot.scope
                && rule
                    .valid_from
                    .is_none_or(|from| from <= snapshot.evaluated_at)
                && rule
                    .valid_until
                    .is_none_or(|until| snapshot.evaluated_at < until)
        })
        .collect();
    if snapshot.actions.iter().any(|action| {
        applicable
            .iter()
            .any(|rule| rule.effect == RuleEffect::Deny && rule.actions.contains(action))
    }) {
        return Verdict::Deny;
    }
    if snapshot.actions.iter().all(|action| {
        applicable
            .iter()
            .any(|rule| rule.effect == RuleEffect::Permit && rule.actions.contains(action))
    }) {
        Verdict::Permit
    } else {
        Verdict::Deny
    }
}

#[test]
fn independent_authorization_examples_require_valid_current_exact_grants() {
    for case in cases() {
        assert_eq!(
            reference(&case.input),
            case.expected,
            "{}: {}",
            case.id,
            case.justification
        );
    }
}

#[test]
fn case_identity_source_and_justification_are_preserved() {
    let mut ids = BTreeSet::new();
    let mut outcomes = BTreeSet::new();
    for case in cases() {
        assert!(ids.insert(case.id), "duplicate case id");
        assert!(case.id.starts_with("AZ-"));
        assert!(case.source.starts_with("execution-ports-v1:2/"));
        assert!(!case.justification.is_empty());
        outcomes.insert(format!("{:?}", case.expected));
    }
    assert_eq!(
        outcomes,
        BTreeSet::from(["Permit", "Deny", "Unknown", "InvalidSnapshot"].map(str::to_owned))
    );
}

#[test]
fn invalid_snapshots_cannot_be_reinterpreted_as_permit_deny_or_unknown() {
    let mut invalid_cases = 0;
    for case in cases() {
        if case.expected == Verdict::InvalidSnapshot {
            invalid_cases += 1;
            assert_eq!(
                reference(&case.input),
                Verdict::InvalidSnapshot,
                "{}",
                case.id
            );
            assert_ne!(reference(&case.input), Verdict::Permit, "{}", case.id);
        }
    }
    assert!(invalid_cases > 0);
}

#[test]
fn rule_and_requested_action_order_do_not_change_the_verdict() {
    for case in cases() {
        let mut reordered = case.input.clone();
        reordered.rules.reverse();
        reordered.actions.reverse();
        for rule in &mut reordered.rules {
            rule.actions.reverse();
        }
        assert_eq!(reference(&reordered), case.expected, "{}", case.id);
    }
}

#[test]
fn every_positive_case_loses_permission_on_current_revocation_or_unchecked_trust() {
    let mut positive_cases = 0;
    for case in cases() {
        if case.expected == Verdict::Permit {
            positive_cases += 1;
            let mut revoked = case.input.clone();
            revoked.revocation = Check::Unsatisfied;
            assert_eq!(reference(&revoked), Verdict::Deny, "{}", case.id);
            let mut unchecked = case.input;
            unchecked.trust = Check::NotChecked;
            assert_eq!(reference(&unchecked), Verdict::Unknown, "{}", case.id);
        }
    }
    assert!(positive_cases > 0);
}

#[test]
fn explicit_snapshot_time_determines_both_interval_boundaries() {
    let mut snapshot = base();
    snapshot.rules[0].valid_from = Some(100);
    snapshot.rules[0].valid_until = Some(102);
    for (now, expected) in [
        (99, Verdict::Deny),
        (100, Verdict::Permit),
        (101, Verdict::Permit),
        (102, Verdict::Deny),
    ] {
        snapshot.evaluated_at = now;
        assert_eq!(reference(&snapshot), expected);
    }
}
