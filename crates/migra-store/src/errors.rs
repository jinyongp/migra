//! Precise validation facts at the physical store boundary. Public category,
//! wording, exit and retry still depend on invocation scope and effect facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObjectValidationError {
    InvalidDescriptor,
    UnsupportedMarker,
    WrongFilesystemProfile,
    SubjectMismatch,
    MarkerMismatch,
    GenerationMismatch {
        expected: migra_contracts::Revision,
        observed: migra_contracts::Revision,
    },
    LengthMismatch {
        expected: u64,
        observed: u64,
    },
    LengthOutsideDescriptor {
        expected: u64,
    },
    BudgetExceeded,
    UploadPoisoned,
    InvalidOffset {
        expected: u64,
        received: u64,
    },
    InvalidChunkRange,
    ReplayBytesDiffer,
    DigestMismatch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SourceValidationError {
    StaleSourceRevision {
        path: migra_contracts::storage::SourcePath,
        expected: migra_contracts::storage::ExpectedRevision,
        observed: Option<migra_contracts::Revision>,
    },
    PinNotLive {
        id: migra_contracts::OpaqueId,
        state: Option<migra_contracts::storage::PinState>,
    },
    InvalidRequest,
    InvalidPath,
    DuplicatePath {
        path: migra_contracts::storage::SourcePath,
    },
    DuplicateObject {
        first: migra_contracts::storage::SourcePath,
        second: migra_contracts::storage::SourcePath,
    },
    ExpectedDigestMismatch {
        path: migra_contracts::storage::SourcePath,
        expected: migra_contracts::Digest,
        observed: migra_contracts::Digest,
    },
    SnapshotDigestMismatch,
    SnapshotReferenceMismatch,
    PreparedManifestMismatch,
    BudgetExceeded,
    SnapshotRootMismatch,
    UnsupportedConsistency,
}
