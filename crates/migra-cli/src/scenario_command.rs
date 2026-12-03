//! Static scenario declarations never open a fixture or launch a runner.
use crate::initialization_command::Publications;
use migra_app::foundation::PortError;
use migra_contracts::{
    self as w, ArtifactRef,
    cli::{TestCaseView, TestListData, TestShowData},
    codec::CodecFailure,
    commands::{CodecError, ContractCodec, ContractId, TypedDocument},
    documents::{
        AuthoredDocument, TestCandidate, TestCleanup, TestExpectation, TestPhase, TestScenario,
        TestSuiteDocument,
    },
    recovery::{EffectKind, EffectSpec},
    registry::BuiltinRegistry,
};
use migra_core::ErrorCode;

pub(crate) struct Suite {
    reference: ArtifactRef,
    cases: Vec<TestCaseView>,
    document: TestSuiteDocument,
}

#[path = "scenario_run.rs"]
pub(crate) mod native;

pub(crate) fn read<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    source: &[u8],
    publications: &Publications,
) -> Result<Suite, PortError> {
    let invalid = || publications.error(ErrorCode::InvalidInput, "test.suite-source");
    let parsed = migra_authoring::toml::read(source, Default::default()).map_err(|_| invalid())?;
    let AuthoredDocument::TestSuite(suite) = parsed.document else {
        return Err(invalid());
    };
    if suite.scenarios.is_empty() || suite.scenarios.len() > 128 {
        return Err(publications.error(ErrorCode::BudgetExceeded, "test.suite-cases"));
    }
    let kind = "migra.test_suite";
    let document = w::protocol::ProtocolCodec::new(registry)
        .canonicalize(
            &ContractId {
                kind: kind.into(),
                revision: 1,
            },
            &TypedDocument::Authored(Box::new(AuthoredDocument::TestSuite(suite.clone()))),
        )
        .map_err(|_| invalid())?;
    let reference = ArtifactRef {
        kind: kind.into(),
        format_revision: 1,
        digest: document.digest,
        byte_length: w::UInt64Decimal(document.bytes.len().to_string()),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut cases = Vec::new();
    for scenario in &suite.scenarios {
        if !seen.insert(scenario.id.0.clone()) {
            return Err(publications.error(ErrorCode::Conflict, "test.duplicate-case"));
        }
        cases.push(case(scenario.clone()));
    }
    Ok(Suite {
        reference,
        cases,
        document: suite,
    })
}

impl Suite {
    pub(crate) fn list(self) -> TestListData {
        TestListData {
            suite_ref: self.reference,
            cases: self.cases,
        }
    }

    pub(crate) fn show(
        self,
        id: &str,
        publications: &Publications,
    ) -> Result<TestShowData, PortError> {
        let case = self
            .cases
            .into_iter()
            .find(|case| case.id == id)
            .ok_or_else(|| publications.error(ErrorCode::NotFound, "test.case-id"))?;
        Ok(TestShowData {
            suite_ref: self.reference,
            case,
        })
    }
}

fn case(scenario: TestScenario) -> TestCaseView {
    let description = match scenario.candidate {
        TestCandidate::Artifact { artifact } => format!("Candidate {}", artifact.digest.0),
        TestCandidate::Registered { reference } => format!("Candidate {}", reference.0),
        TestCandidate::Source { file, .. } => format!("Compile {}", file.0),
    };
    let setup_effects = scenario
        .fixtures
        .into_iter()
        .map(|fixture| EffectSpec {
            kind: EffectKind::LocalRead,
            resource_path: Some(fixture.file.0),
            conditional_on: None,
        })
        .collect::<Vec<_>>();
    let cleanup_effects = match scenario.cleanup {
        TestCleanup::Retain => vec![],
        TestCleanup::OwnedIsolated { recipe, .. } => vec![EffectSpec {
            kind: EffectKind::LocalRead,
            resource_path: Some(recipe.0),
            conditional_on: None,
        }],
    };
    let assertions = scenario
        .expectations
        .into_iter()
        .map(|expectation| match expectation {
            TestExpectation::Success { phase } => format!("{} succeeds", name(phase)),
            TestExpectation::Failure {
                phase,
                exit_code,
                diagnostic_code,
                ..
            } => format!(
                "{} exits {exit_code} with {}",
                name(phase),
                diagnostic_code.0
            ),
            TestExpectation::Predicate {
                phase,
                predicate,
                expected,
            } => format!(
                "{} checks {} equals {expected}",
                name(phase),
                predicate.file.0
            ),
        })
        .collect();
    TestCaseView {
        id: scenario.id.0,
        description,
        setup_effects,
        assertions,
        cleanup_effects,
    }
}

fn name(phase: TestPhase) -> &'static str {
    match phase {
        TestPhase::Setup => "Setup",
        TestPhase::Migration => "Migration",
        TestPhase::Assertion => "Assertion",
        TestPhase::Cleanup => "Cleanup",
    }
}
