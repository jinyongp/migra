//! Independent management reference scenarios. The oracle is test-only: it
//! checks the stated obligations, never calls a real issuer, editor, store,
//! fixture provider, migration runner, or authorization implementation.
use migra_app::foundation::{CallContext, MutationOutcome, PortError, PortFuture};
use migra_app::management::*;
use migra_core::EvidenceRef;
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Decision {
    Continue,
    Replay,
    Unknown,
    Reject,
    Conflict,
    Retain,
    Pass,
    Fail,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Next {
    ReserveOriginalMapping,
    UseOriginalMapping,
    LookupOriginal,
    NoDispatch,
    InitializeFixedBytes,
    PreserveOriginalMapping,
    UseOriginalResult,
    ReturnMetadataOnly,
    ObtainFixedDependency,
    VerifyCurrentTrust,
    SourceCas,
    PreserveSourceAndStage,
    IssuerCas,
    ReconcileOriginal,
    PreserveOriginalGrant,
    DispatchFixedScenario,
    OpenRegisteredFixture,
    ReadFixedSuiteOnly,
    RetainLeaseAndPins,
    RecordPhaseEvidence,
    PublishPinPlanBeforeDispatch,
    ReleaseAccessOnly,
    RevalidateGrantBeforeDispatch,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Verdict {
    decision: Decision,
    next: Next,
}

fn verdict(decision: Decision, next: Next) -> Verdict {
    Verdict { decision, next }
}

struct Facts<'a>(&'a Map<String, Value>);
impl<'a> Facts<'a> {
    fn keys(&self, declared: &[&str]) {
        assert_eq!(
            self.0.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            declared.iter().copied().collect(),
            "fixture facts have missing/unknown fields"
        );
    }
    fn flag(&self, key: &str) -> bool {
        self.0[key].as_bool().expect("boolean fact")
    }
    fn text(&self, key: &str, allowed: &[&str]) -> &'a str {
        let text = self.0[key].as_str().expect("enum fact");
        assert!(allowed.contains(&text), "unknown enum {key}={text}");
        text
    }
    fn count(&self, key: &str) -> u64 {
        self.0[key].as_u64().expect("unsigned count")
    }
    fn integers(&self, key: &str) -> Vec<i32> {
        let result: Vec<_> = self.0[key]
            .as_array()
            .expect("integer set")
            .iter()
            .map(|value| i32::try_from(value.as_i64().expect("integer")).expect("bounded Int32"))
            .collect();
        assert_eq!(
            result.iter().copied().collect::<BTreeSet<_>>().len(),
            result.len(),
            "duplicate Int32 set item"
        );
        result
    }
    fn names(&self, key: &str) -> Vec<&'a str> {
        let result: Vec<_> = self.0[key]
            .as_array()
            .expect("name set")
            .iter()
            .map(|value| {
                let name = value.as_str().expect("name");
                assert!(!name.is_empty() && !name.contains('\0'));
                name
            })
            .collect();
        assert_eq!(
            result.iter().copied().collect::<BTreeSet<_>>().len(),
            result.len(),
            "duplicate name set item"
        );
        result
    }
}

fn oracle(area: &str, facts: &Value) -> Verdict {
    use Decision::*;
    use Next::*;
    let f = Facts(facts.as_object().expect("facts object"));
    match area {
        "identity" => {
            f.keys(&["lookup", "allocation", "purpose_matches", "reservation"]);
            let lookup = f.text(
                "lookup",
                &[
                    "authoritative_new",
                    "existing",
                    "unknown",
                    "outside_retention",
                    "denied",
                ],
            );
            let allocation = f.text("allocation", &["succeeded", "failed", "not_attempted"]);
            let reservation = f.text("reservation", &["won", "lost", "not_attempted"]);
            if lookup == "existing" {
                return verdict(
                    if allocation == "not_attempted" {
                        Replay
                    } else {
                        Reject
                    },
                    UseOriginalMapping,
                );
            }
            if matches!(lookup, "unknown" | "outside_retention") {
                return verdict(
                    if allocation == "not_attempted" {
                        Unknown
                    } else {
                        Reject
                    },
                    LookupOriginal,
                );
            }
            if lookup == "denied" || allocation != "succeeded" || !f.flag("purpose_matches") {
                return verdict(Reject, NoDispatch);
            }
            if reservation == "lost" {
                verdict(Replay, UseOriginalMapping)
            } else if reservation == "won" {
                verdict(Continue, UseOriginalMapping)
            } else {
                verdict(Continue, ReserveOriginalMapping)
            }
        }
        "init" => {
            f.keys(&[
                "mapping",
                "generated_before_reserve",
                "meaning_matches",
                "bytes_present",
                "files",
                "unique_paths",
                "digests_match",
                "config",
                "overwrite",
                "db_io",
                "phase",
            ]);
            let mapping = f.text(
                "mapping",
                &["unrecorded", "reserved", "existing", "unknown"],
            );
            let phase = f.text(
                "phase",
                &[
                    "not_started",
                    "host_journal",
                    "source_publication",
                    "project_catalog",
                    "result_publication",
                    "completed",
                    "unknown",
                ],
            );
            if f.flag("generated_before_reserve") || mapping == "unrecorded" {
                return verdict(Reject, ReserveOriginalMapping);
            }
            if !f.flag("meaning_matches") {
                return verdict(Reject, PreserveOriginalMapping);
            }
            if mapping == "unknown"
                || matches!(
                    phase,
                    "host_journal"
                        | "source_publication"
                        | "project_catalog"
                        | "result_publication"
                        | "unknown"
                )
            {
                return verdict(Unknown, LookupOriginal);
            }
            if phase == "completed" {
                return verdict(Replay, UseOriginalResult);
            }
            if !f.flag("bytes_present")
                || f.count("files") == 0
                || !f.flag("unique_paths")
                || !f.flag("digests_match")
                || f.text("config", &["toml1_versionless", "versioned_toml", "yaml"])
                    != "toml1_versionless"
                || f.flag("overwrite")
                || f.flag("db_io")
            {
                return verdict(Reject, PreserveOriginalMapping);
            }
            verdict(Continue, InitializeFixedBytes)
        }
        "metadata" => {
            f.keys(&[
                "selection",
                "requirements",
                "exact",
                "source_allowed",
                "trust",
                "local_manifest",
                "digest_matches",
                "code_hook",
                "install",
                "activate",
                "db_io",
            ]);
            let selection = f.text("selection", &["components", "cli_release"]);
            if !f.flag("exact")
                || (selection == "components" && f.count("requirements") == 0)
                || !f.flag("source_allowed")
                || !f.flag("digest_matches")
                || f.flag("code_hook")
                || f.flag("install")
                || f.flag("activate")
                || f.flag("db_io")
            {
                return verdict(Reject, NoDispatch);
            }
            if f.text("trust", &["verified", "unknown", "denied"]) != "verified" {
                return verdict(Reject, VerifyCurrentTrust);
            }
            if selection == "cli_release" && !f.flag("local_manifest") {
                return verdict(Reject, ObtainFixedDependency);
            }
            verdict(Continue, ReturnMetadataOnly)
        }
        "editor" => {
            f.keys(&[
                "tty",
                "authorized",
                "fixed_program",
                "shell",
                "path_search",
                "stage_only",
                "process",
                "checked",
                "revision",
                "restart",
                "ack",
            ]);
            let process = f.text(
                "process",
                &["not_started", "edited", "unchanged", "failed", "unknown"],
            );
            if !f.flag("tty")
                || !f.flag("authorized")
                || !f.flag("fixed_program")
                || f.flag("shell")
                || f.flag("path_search")
            {
                return verdict(Reject, NoDispatch);
            }
            if !f.flag("stage_only") {
                return verdict(Reject, PreserveSourceAndStage);
            }
            if f.flag("restart") {
                return verdict(
                    Reject,
                    if process == "unknown" {
                        LookupOriginal
                    } else {
                        NoDispatch
                    },
                );
            }
            if process == "unknown" || f.text("ack", &["received", "lost"]) == "lost" {
                return verdict(Unknown, LookupOriginal);
            }
            if process == "unchanged" {
                return verdict(Continue, UseOriginalResult);
            }
            if process == "failed" || !f.flag("checked") {
                return verdict(Reject, PreserveSourceAndStage);
            }
            match f.text("revision", &["matches", "stale", "unknown"]) {
                "stale" => verdict(Conflict, PreserveSourceAndStage),
                "unknown" => verdict(Unknown, LookupOriginal),
                _ => verdict(Continue, SourceCas),
            }
        }
        "waiver" => {
            f.keys(&[
                "operation",
                "trusted_issuer",
                "independent_issuer",
                "findings",
                "allowed_findings",
                "protected_blocker",
                "bindings_match",
                "current_trust",
                "expired",
                "revoked",
                "issuer_revision_matches",
                "ack",
                "revocation_evidence",
            ]);
            let operation = f.text("operation", &["issue", "use", "revoke"]);
            let blocker = f.text(
                "protected_blocker",
                &["none", "unknown", "identity", "guard", "proof"],
            );
            if blocker == "unknown" {
                return verdict(Reject, ReconcileOriginal);
            }
            if blocker != "none"
                || !f.flag("trusted_issuer")
                || !f.flag("independent_issuer")
                || f.count("findings") == 0
                || !f.flag("allowed_findings")
                || !f.flag("bindings_match")
            {
                return verdict(Reject, NoDispatch);
            }
            if !f.flag("current_trust") {
                return verdict(Reject, VerifyCurrentTrust);
            }
            if operation == "use" && (f.flag("expired") || f.flag("revoked")) {
                return verdict(Reject, NoDispatch);
            }
            if !f.flag("issuer_revision_matches") {
                return verdict(Conflict, LookupOriginal);
            }
            if f.text("ack", &["received", "lost"]) == "lost" {
                return verdict(Unknown, LookupOriginal);
            }
            if operation == "revoke" && !f.flag("revocation_evidence") {
                return verdict(Reject, PreserveOriginalGrant);
            }
            if operation == "use" {
                return verdict(Continue, RevalidateGrantBeforeDispatch);
            }
            verdict(Continue, IssuerCas)
        }
        "fixture" => {
            f.keys(&[
                "action",
                "active_access",
                "facts_only",
                "fixture_matches",
                "owner_current",
                "lease_current",
                "pins_current",
                "isolation_supported",
                "scope_allowed",
                "provision",
                "implicit_cleanup",
                "job",
            ]);
            let action = f.text("action", &["list", "show", "open", "run", "release"]);
            if f.flag("provision") || f.flag("implicit_cleanup") {
                return verdict(Reject, NoDispatch);
            }
            if matches!(action, "list" | "show") {
                return verdict(
                    if f.flag("active_access") {
                        Reject
                    } else {
                        Continue
                    },
                    ReadFixedSuiteOnly,
                );
            }
            if action == "release" && f.text("job", &["none", "running", "unknown"]) != "none" {
                return verdict(Retain, RetainLeaseAndPins);
            }
            if matches!(action, "open" | "run" | "release")
                && (!f.flag("fixture_matches")
                    || !f.flag("owner_current")
                    || !f.flag("lease_current")
                    || !f.flag("pins_current")
                    || !f.flag("isolation_supported")
                    || !f.flag("scope_allowed"))
            {
                return verdict(Reject, OpenRegisteredFixture);
            }
            if matches!(action, "run" | "release")
                && (!f.flag("active_access") || f.flag("facts_only"))
            {
                return verdict(Reject, OpenRegisteredFixture);
            }
            if action == "release" {
                return verdict(Continue, ReleaseAccessOnly);
            }
            if action == "open" {
                return verdict(Continue, OpenRegisteredFixture);
            }
            verdict(Continue, DispatchFixedScenario)
        }
        "assertion" => {
            f.keys(&[
                "phase_matches",
                "declared_exit_codes",
                "declared_diagnostics",
                "actual_exit",
                "actual_diagnostics",
                "effect_condition",
                "process",
            ]);
            let exits = f.integers("declared_exit_codes");
            let diagnostic_codes = f.names("declared_diagnostics");
            if exits.is_empty() && diagnostic_codes.is_empty() {
                return verdict(Reject, NoDispatch);
            }
            let process = f.text("process", &["exited", "running", "unknown", "signalled"]);
            if matches!(process, "running" | "unknown")
                || f.text("effect_condition", &["satisfied", "unsatisfied", "unknown"]) == "unknown"
            {
                return verdict(Unknown, RetainLeaseAndPins);
            }
            if process == "signalled" {
                return verdict(Fail, RecordPhaseEvidence);
            }
            let actual_exit = i32::try_from(f.0["actual_exit"].as_i64().expect("actual exit"))
                .expect("Int32 exit");
            let actual_codes = f.names("actual_diagnostics");
            let exit_matches = exits.is_empty() || exits.contains(&actual_exit);
            let diagnostics_match = diagnostic_codes.is_empty()
                || diagnostic_codes
                    .iter()
                    .all(|code| actual_codes.contains(code));
            if f.flag("phase_matches")
                && exit_matches
                && diagnostics_match
                && f.text("effect_condition", &["satisfied", "unsatisfied", "unknown"])
                    == "satisfied"
            {
                verdict(Pass, RecordPhaseEvidence)
            } else {
                verdict(Fail, RecordPhaseEvidence)
            }
        }
        "cleanup" => {
            f.keys(&[
                "effect",
                "cleanup_policy",
                "owned_scope",
                "authorized",
                "cleanup_succeeded",
                "assertions_passed",
                "migration_succeeded",
            ]);
            if f.text(
                "effect",
                &["none", "not_started", "partial", "complete", "unknown"],
            ) == "unknown"
                || f.text("cleanup_policy", &["on_confirmed_safe", "retain"]) == "retain"
            {
                return verdict(Retain, RetainLeaseAndPins);
            }
            if !f.flag("owned_scope") || !f.flag("authorized") {
                return verdict(Reject, RetainLeaseAndPins);
            }
            if !f.flag("cleanup_succeeded")
                || !f.flag("assertions_passed")
                || !f.flag("migration_succeeded")
            {
                verdict(Fail, RecordPhaseEvidence)
            } else {
                verdict(Pass, RecordPhaseEvidence)
            }
        }
        "builder" => {
            f.keys(&[
                "fixed_suite_match",
                "schema_valid",
                "closure_complete",
                "context",
                "operation",
                "builder_supported",
                "target_or_process_io",
                "publish_before_execution",
            ]);
            let context = f.text("context", &["graph", "metadata"]);
            let operation = f.text("operation", &["business", "metadata"]);
            if !f.flag("fixed_suite_match")
                || !f.flag("schema_valid")
                || !f.flag("closure_complete")
                || (operation == "business" && context != "graph")
                || !f.flag("builder_supported")
                || f.flag("target_or_process_io")
                || !f.flag("publish_before_execution")
            {
                verdict(Reject, NoDispatch)
            } else {
                verdict(Continue, PublishPinPlanBeforeDispatch)
            }
        }
        _ => panic!("unknown management area {area}"),
    }
}

fn expected(value: &Value) -> Verdict {
    use Decision::*;
    use Next::*;
    let decision = match value["decision"].as_str().expect("expected decision") {
        "continue" => Continue,
        "replay" => Replay,
        "unknown" => Unknown,
        "reject" => Reject,
        "conflict" => Conflict,
        "retain" => Retain,
        "pass" => Pass,
        "fail" => Fail,
        other => panic!("unknown expected decision {other}"),
    };
    let next = match value["next"].as_str().expect("expected next action") {
        "reserve_original_mapping" => ReserveOriginalMapping,
        "use_original_mapping" => UseOriginalMapping,
        "lookup_original" => LookupOriginal,
        "no_dispatch" => NoDispatch,
        "initialize_fixed_bytes" => InitializeFixedBytes,
        "preserve_original_mapping" => PreserveOriginalMapping,
        "use_original_result" => UseOriginalResult,
        "return_metadata_only" => ReturnMetadataOnly,
        "obtain_fixed_dependency" => ObtainFixedDependency,
        "verify_current_trust" => VerifyCurrentTrust,
        "source_cas" => SourceCas,
        "preserve_source_and_stage" => PreserveSourceAndStage,
        "issuer_cas" => IssuerCas,
        "reconcile_original" => ReconcileOriginal,
        "preserve_original_grant" => PreserveOriginalGrant,
        "dispatch_fixed_scenario" => DispatchFixedScenario,
        "open_registered_fixture" => OpenRegisteredFixture,
        "read_fixed_suite_only" => ReadFixedSuiteOnly,
        "retain_lease_and_pins" => RetainLeaseAndPins,
        "record_phase_evidence" => RecordPhaseEvidence,
        "publish_pin_plan_before_dispatch" => PublishPinPlanBeforeDispatch,
        "release_access_only" => ReleaseAccessOnly,
        "revalidate_grant_before_dispatch" => RevalidateGrantBeforeDispatch,
        other => panic!("unknown expected next action {other}"),
    };
    verdict(decision, next)
}

fn cases() -> Vec<Value> {
    let document: Value = serde_json::from_str(include_str!("../fixtures/management-cases.json"))
        .expect("management fixture JSON");
    assert_eq!(document["contract"], "migra.management.conformance.v1");
    assert_eq!(document["provider_implemented"], false);
    document["cases"].as_array().expect("case list").clone()
}

#[test]
fn independently_authored_management_cases_match_the_test_only_oracle() {
    for case in cases() {
        assert_eq!(
            oracle(case["area"].as_str().unwrap(), &case["facts"]),
            expected(&case["expected"]),
            "case {}",
            case["id"]
        );
    }
}

#[test]
fn fixture_ids_are_unique_and_every_declared_management_boundary_has_cases() {
    let scenarios = cases();
    let ids: BTreeSet<_> = scenarios
        .iter()
        .map(|case| case["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids.len(), scenarios.len());
    let areas: BTreeSet<_> = scenarios
        .iter()
        .map(|case| case["area"].as_str().unwrap())
        .collect();
    assert_eq!(
        areas,
        BTreeSet::from([
            "identity",
            "init",
            "metadata",
            "editor",
            "waiver",
            "fixture",
            "assertion",
            "cleanup",
            "builder"
        ])
    );
}

#[test]
fn expected_failure_requires_all_declared_matchers_and_independent_effect_condition() {
    let fixture = cases()
        .into_iter()
        .find(|case| case["id"] == "scenario-declared-failure-both-axes")
        .unwrap();
    let mut facts = fixture["facts"].clone();
    facts["declared_diagnostics"] = serde_json::json!(["migra.execution.confirmed_failure"]);
    assert_eq!(oracle("assertion", &facts).decision, Decision::Pass);
    facts["actual_diagnostics"] = serde_json::json!(["migra.unrelated.failure"]);
    assert_eq!(oracle("assertion", &facts).decision, Decision::Fail);
    facts["actual_diagnostics"] = serde_json::json!(["migra.execution.confirmed_failure"]);
    facts["effect_condition"] = serde_json::json!("unknown");
    assert_eq!(
        oracle("assertion", &facts),
        verdict(Decision::Unknown, Next::RetainLeaseAndPins)
    );
}

#[test]
fn fixture_shape_failures_are_not_silently_ignored() {
    let fixture = cases()
        .into_iter()
        .find(|case| case["id"] == "metadata-exact-components")
        .unwrap();
    let mut unknown = fixture["facts"].clone();
    unknown["allow_unsafe_install"] = Value::Bool(true);
    assert!(std::panic::catch_unwind(|| oracle("metadata", &unknown)).is_err());
    let mut missing = fixture["facts"].clone();
    missing.as_object_mut().unwrap().remove("exact");
    assert!(std::panic::catch_unwind(|| oracle("metadata", &missing)).is_err());
    let mut unknown_enum = fixture["facts"].clone();
    unknown_enum["selection"] = serde_json::json!("latest_from_network");
    assert!(std::panic::catch_unwind(|| oracle("metadata", &unknown_enum)).is_err());
}

#[test]
fn identity_supply_is_a_separate_purpose_typed_port() {
    fn consumer<T: IdentitySourcePort + ?Sized>() {
        type Allocation = Result<AllocatedIdentity, PortError>;
        let _: fn(&T, &CallContext, IdentityPurpose) -> Allocation = T::allocate;
    }
    consumer::<dyn IdentitySourcePort>();
}

#[test]
fn registered_use_cases_keep_transport_request_identity_until_reservation() {
    use migra_app::foundation::{CommandEntryContext, ManagementEntryContext, UseCaseResult};
    use migra_contracts::{cli::binding::EnvCreate, commands::CommandContract};
    fn consumer<T: CommandUseCase<EnvCreate> + ?Sized>() {
        type Input = <EnvCreate as CommandContract>::Input;
        type Data = <EnvCreate as CommandContract>::Data;
        type Outcome<'a> = PortFuture<'a, Result<UseCaseResult<Data>, PortError>>;
        let _: for<'a> fn(&'a T, CommandEntryContext, Input) -> Outcome<'a> = T::execute;
    }
    consumer::<dyn CommandUseCase<EnvCreate>>();

    // The identity is not reduced to a wire string or hidden inside the body.
    let _: fn(CommandEntryContext) -> Option<migra_core::RequestId> = |entry| entry.request_id;
    let _: fn(ManagementEntryContext) -> migra_core::RequestId = |entry| entry.request_id;
}

#[test]
fn fixture_process_borrows_the_active_capability_and_release_consumes_it() {
    let active_capability: for<'a> fn(ScenarioProcessRequest<'a>) -> &'a dyn FixtureAccess =
        |request| request.fixture;
    let _ = active_capability;
    fn consuming_release<T: FixtureAccess + ?Sized>() {
        let _: fn(Box<T>, Vec<EvidenceRef>) -> PortFuture<'static, FixtureRelease> = T::release;
    }
    consuming_release::<dyn FixtureAccess>();
}

#[test]
fn management_boundaries_preserve_durable_mutation_and_original_observation_types() {
    fn initialization<T: ProjectInitPort + ?Sized>() {
        type Reservation<'a> = PortFuture<'a, MutationOutcome<InitMapping>>;
        type Initialization<'a> = PortFuture<'a, MutationOutcome<InitializedProject>>;
        type Lookup<'a> = PortFuture<'a, Result<InitObservation, PortError>>;
        let _: for<'a> fn(&'a T, ProjectInitReservation) -> Reservation<'a> = T::reserve;
        let _: for<'a> fn(&'a T, ProjectInitRequest) -> Initialization<'a> = T::initialize;
        let _: for<'a> fn(&'a T, InitLookup) -> Lookup<'a> = T::lookup;
    }
    fn editor<T: EditorPort + ?Sized>() {
        let _: for<'a> fn(&'a T, EditorQuery) -> PortFuture<'a, EditorOutcome> = T::observe;
    }
    fn waivers<T: WaiverAuthorityPort + ?Sized>() {
        type Grant<'a> = PortFuture<'a, MutationOutcome<WaiverGrant>>;
        let _: for<'a> fn(&'a T, WaiverIssueRequest) -> Grant<'a> = T::issue;
        let _: for<'a> fn(&'a T, WaiverRevokeRequest) -> Grant<'a> = T::revoke;
    }
    fn pure_builder<T: ScenarioBuilderPort + ?Sized>() {
        let _: fn(
            &T,
            ScenarioBuildRequest,
        ) -> Result<migra_core::CandidateBundle, migra_core::Diagnostics> = T::compile;
    }
    initialization::<dyn ProjectInitPort>();
    editor::<dyn EditorPort>();
    waivers::<dyn WaiverAuthorityPort>();
    pure_builder::<dyn ScenarioBuilderPort>();
}

#[test]
fn independent_adversarial_mutations_cannot_widen_authority_or_effects() {
    let scenarios = cases();
    let mutations = [
        ("metadata-exact-components", "source_allowed", false),
        ("metadata-exact-components", "install", true),
        ("metadata-exact-components", "db_io", true),
        ("editor-private-stage-and-cas", "authorized", false),
        ("editor-private-stage-and-cas", "fixed_program", false),
        ("editor-private-stage-and-cas", "path_search", true),
        ("waiver-independent-issuer", "trusted_issuer", false),
        ("waiver-independent-issuer", "allowed_findings", false),
        ("waiver-independent-issuer", "bindings_match", false),
        ("fixture-active-access", "fixture_matches", false),
        ("fixture-active-access", "pins_current", false),
        ("fixture-active-access", "isolation_supported", false),
        ("fixture-active-access", "scope_allowed", false),
        ("fixture-open-registered-only", "owner_current", false),
        ("fixture-open-registered-only", "isolation_supported", false),
        (
            "fixture-release-no-job-only-releases-access",
            "active_access",
            false,
        ),
        (
            "fixture-release-no-job-only-releases-access",
            "facts_only",
            true,
        ),
        (
            "scenario-native-builder-plan-first",
            "fixed_suite_match",
            false,
        ),
        ("scenario-native-builder-plan-first", "schema_valid", false),
        (
            "scenario-native-builder-plan-first",
            "closure_complete",
            false,
        ),
    ];
    for (fixture_id, fact, replacement) in mutations {
        let fixture = scenarios
            .iter()
            .find(|case| case["id"] == fixture_id)
            .expect("independent baseline");
        let area = fixture["area"].as_str().unwrap();
        let mut changed = fixture["facts"].clone();
        assert_ne!(
            changed[fact],
            Value::Bool(replacement),
            "mutation must change the premise"
        );
        changed[fact] = Value::Bool(replacement);
        assert_eq!(
            oracle(area, &changed).decision,
            Decision::Reject,
            "{fixture_id}: {fact}"
        );
    }
}
