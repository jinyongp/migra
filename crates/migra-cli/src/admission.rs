//! Assessment of failures before application dispatch. Diagnostic text, codes,
//! ordering and any state of a queried run have no authority over this result.
use crate::{diagnostics::AdmissionBoundary, inputs::InputIssue, parse::AdmissionCause};
use migra_authoring::AuthoringBoundaryFailure as Authored;
use migra_contracts::{
    classifier::{AssessmentEngine, AssessmentError},
    commands::CodecErrorCode as Codec,
    *,
};
use migra_platform::PlatformErrorCode as Native;

/// This scope ends before runtime service initialization. It establishes no
/// facts about prior attempts, remote targets or effects of a queried subject.
pub fn assess(
    engine: &AssessmentEngine,
    cause: &AdmissionCause,
    boundary: AdmissionBoundary,
) -> Result<SemanticAssessment, AssessmentError> {
    let (basis, category) = match cause {
        AdmissionCause::Assessment(_) => (FailureBasis::InternalFailure, FailureCategory::Internal),
        AdmissionCause::Codec(cause) => match cause.code {
            Codec::UnresolvedSchema => (
                FailureBasis::UnavailableDependency,
                FailureCategory::Dependency,
            ),
            Codec::UnsupportedContract
                if !matches!(boundary, AdmissionBoundary::CommandSelection) =>
            {
                (FailureBasis::Unsupported, FailureCategory::Unsupported)
            }
            Codec::InvalidUtf8
            | Codec::DuplicateKey
            | Codec::TrailingDocument
            | Codec::InvalidJson
            | Codec::UnknownField
            | Codec::MissingField
            | Codec::InvalidType
            | Codec::InvalidValue
            | Codec::UnsupportedContract
            | Codec::NoncanonicalValue
            | Codec::ResourceLimit => (FailureBasis::InvalidInput, FailureCategory::Input),
        },
        AdmissionCause::Input(InputIssue::Native(cause)) => match cause.code {
            Native::PermissionDenied => (FailureBasis::AuthorityDenied, FailureCategory::Authority),
            Native::IdentityChanged => (FailureBasis::StateConflict, FailureCategory::Conflict),
            Native::Missing
            | Native::AlreadyExists
            | Native::Busy
            | Native::Deadline
            | Native::Io => (
                FailureBasis::UnavailableDependency,
                FailureCategory::Dependency,
            ),
            Native::Unsupported => (FailureBasis::Unsupported, FailureCategory::Unsupported),
            Native::InvalidPath | Native::BudgetExceeded => {
                (FailureBasis::InvalidInput, FailureCategory::Input)
            }
            Native::Corrupt | Native::Internal => {
                (FailureBasis::InternalFailure, FailureCategory::Internal)
            }
        },
        AdmissionCause::Input(InputIssue::Document(cause)) => match cause.kind {
            Authored::UnsupportedReader
            | Authored::UnsupportedDslVersion
            | Authored::UnknownDocumentKind
            | Authored::UnsupportedVocabulary => {
                (FailureBasis::Unsupported, FailureCategory::Unsupported)
            }
            Authored::InvalidUtf8
            | Authored::TomlSyntax
            | Authored::DuplicateDefinition
            | Authored::UnsupportedTomlValue
            | Authored::UnsafeInteger
            | Authored::UnknownSemanticField
            | Authored::TypeMismatch
            | Authored::ProjectInlineVersion
            | Authored::BudgetExceeded
            | Authored::InvalidVirtualPath => (FailureBasis::InvalidInput, FailureCategory::Input),
            // These belong to later compilation/publication boundaries. Receiving
            // them from a document reader is an internal boundary violation.
            Authored::MissingPinnedBytes
            | Authored::LockProjectionMismatch
            | Authored::SchemaClosureEscape
            | Authored::DuplicateIdentity
            | Authored::UnresolvedReference
            | Authored::DependencyCycle
            | Authored::PhaseMismatch
            | Authored::ContainerScopeEscape
            | Authored::UnsupportedOperation
            | Authored::UnsupportedCapability
            | Authored::TransactionMismatch
            | Authored::MissingObligationMapping
            | Authored::WriterRequired
            | Authored::WriterAttemptMismatch
            | Authored::WriterOutcomeUnknown
            | Authored::GeneratedBlobMismatch
            | Authored::FormatSemanticChange
            | Authored::CommentAttachmentChanged
            | Authored::UnsupportedUpgrade
            | Authored::LossyUpgrade
            | Authored::StaleSourceRevision
            | Authored::PublicationUnknown => {
                (FailureBasis::InternalFailure, FailureCategory::Internal)
            }
        },
    };
    engine.assess(&TypedFailureFacts {
        contract: CompletionContract::Query,
        completion: CompletionFact::NotReached,
        dispatch: DispatchStage::NotApplicable,
        effect: EffectStatus::None,
        effect_resolution: EffectResolution::NotApplicable,
        condition: ConditionStatus::NotChecked,
        output: OutputKnowledge::NotRequired,
        required_effect: false,
        required_condition: false,
        required_completion: false,
        same_request_verified: false,
        reporting_failed: false,
        failures: vec![TypedFailureFact {
            basis,
            category,
            phase: Phase::BeforeDispatch,
            causal_rank: 0,
            obligation: FailureObligation::Contract,
        }],
        queried_subject_effect: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_admission_failures_keep_their_actual_responsibility_and_no_effects() {
        let engine = AssessmentEngine::builtin().unwrap();
        for (code, exit) in [
            (Native::PermissionDenied, 3),
            (Native::IdentityChanged, 4),
            (Native::Missing, 8),
            (Native::AlreadyExists, 8),
            (Native::Busy, 8),
            (Native::Deadline, 8),
            (Native::Io, 8),
            (Native::Unsupported, 2),
            (Native::InvalidPath, 2),
            (Native::BudgetExceeded, 2),
            (Native::Corrupt, 1),
            (Native::Internal, 1),
        ] {
            let cause =
                AdmissionCause::Input(InputIssue::Native(migra_platform::input::InputFailure {
                    code,
                    os_code: None,
                }));
            let result = assess(&engine, &cause, AdmissionBoundary::RequestDocument).unwrap();
            assert_eq!(result.assessment.code, exit);
            assert_eq!(result.effect_status, EffectStatus::None);
            assert_eq!(result.condition_status, ConditionStatus::NotChecked);
        }
    }
    #[test]
    fn selection_and_schema_resolution_are_not_execution_failures() {
        let engine = AssessmentEngine::builtin().unwrap();
        let unsupported = AdmissionCause::Codec(Codec::UnsupportedContract.into());
        let selection = assess(&engine, &unsupported, AdmissionBoundary::CommandSelection).unwrap();
        let contract = assess(&engine, &unsupported, AdmissionBoundary::RequestDocument).unwrap();
        assert_eq!(selection.assessment.reason, AssessmentReason::InvalidInput);
        assert_eq!(contract.assessment.reason, AssessmentReason::Unsupported);
        let unavailable = AdmissionCause::Codec(Codec::UnresolvedSchema.into());
        assert_eq!(
            assess(&engine, &unavailable, AdmissionBoundary::RequestDocument)
                .unwrap()
                .assessment
                .code,
            8
        );
    }
    #[test]
    fn internal_reader_and_policy_faults_do_not_blame_input() {
        let engine = AssessmentEngine::builtin().unwrap();
        for cause in [
            AdmissionCause::Assessment(AssessmentError::InvalidPolicy),
            AdmissionCause::Input(InputIssue::Document(migra_authoring::toml::ReadFailure {
                kind: Authored::PublicationUnknown,
                range: None,
                pointer: None,
                related: vec![],
            })),
        ] {
            let result = assess(&engine, &cause, AdmissionBoundary::RequestDocument).unwrap();
            assert_eq!(result.assessment.code, 1);
            assert_eq!(result.assessment.reason, AssessmentReason::InternalFailure);
        }
    }
}
