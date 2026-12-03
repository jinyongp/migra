#![forbid(unsafe_code)]

pub mod assembly;
pub mod backend;
pub mod change_assets;
pub mod compiler;
pub mod composition;
pub mod format;
pub mod frontend;
pub mod initialization;
pub mod lowering;
pub mod project;
pub mod schema;
mod schema_set;
pub mod static_compile;
pub mod toml;
pub mod values;

use migra_app::authoring::{FormatReport, FormatRequest, UpgradeReport, UpgradeRequest};
use migra_app::foundation::PortError;
use migra_core::*;

pub use migra_app::authoring::{AuthoringPort, StaticWriter};

/// Exact bytes supplied by the caller; references never trigger filesystem or
/// network resolution inside the validator.
#[derive(Clone)]
pub struct SchemaValidationBytes {
    pub reference: ArtifactRef,
    pub bytes: Bytes,
}

pub struct SchemaValidationRequest {
    pub subject: SchemaValidationBytes,
    pub schema: SchemaRef,
    pub schemas: SchemaClosure,
    /// Exactly the locked schema closure; missing or additional references are
    /// rejected. Validation never expands source maps, dependency lookup or pins.
    pub schema_documents: Vec<SchemaValidationBytes>,
    /// Complete pinned component, including its manifest and runtime assets.
    pub validator: PinnedComponent,
    pub budget: ResourceBudget,
}

pub struct SchemaValidationResult<P: SchemaValidationAttestation> {
    pub proof: P,
    /// The caller can publish the exact report bytes named in the proof claims.
    /// Issuance does not claim that publication or retention already succeeded.
    pub report: SchemaValidationBytes,
}

/// The trusted composition binds this backend to one exact pinned component.
/// Success requires the actual fixed bytes, digest/length checks, strict decoding
/// and complete offline schema validation. Missing bytes, unresolved references,
/// unsupported vocabulary, profile mismatch or exhausted budget cannot issue a
/// proof. The returned private backend type is not a deserializable wire DTO.
/// Claims and report bytes must bind the exact schema, subject, validator closure
/// and report digest; emitting a report does not grant execution authority.
pub trait SchemaValidationProvider: Send + Sync {
    type Proof: SchemaValidationAttestation + 'static;
    fn validator(&self) -> &PinnedComponent;
    fn validate(
        &self,
        request: SchemaValidationRequest,
    ) -> Result<SchemaValidationResult<Self::Proof>, PortError>;
}

pub const SOURCE_ENCODING: &str = "UTF-8";
pub const TOML_SYNTAX_PROFILE: &str = "toml-1.0";
pub const CANONICAL_PROFILE: &str = "jcs-rfc8785-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhysicalSourceNewlines {
    CrLfToLfBeforeTomlParse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EscapedStringNewlines {
    DecodeTomlEscapesWithoutPostDecodeReplacement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawBytePolicy {
    Preserve,
}

/// This policy belongs to the exact locked normalizer component. It applies to
/// physical source newline bytes before parsing, including multiline strings;
/// explicit `\r`/`\n` escapes retain TOML meaning. Source maps point back to the
/// original UTF-8 bytes. Native files are outside this interpretation profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TomlTextPolicy {
    pub physical_source_newlines: PhysicalSourceNewlines,
    pub escaped_string_newlines: EscapedStringNewlines,
    pub source_snapshot_bytes: RawBytePolicy,
    pub native_asset_bytes: RawBytePolicy,
}

pub const TOML_TEXT_POLICY: TomlTextPolicy = TomlTextPolicy {
    physical_source_newlines: PhysicalSourceNewlines::CrLfToLfBeforeTomlParse,
    escaped_string_newlines: EscapedStringNewlines::DecodeTomlEscapesWithoutPostDecodeReplacement,
    source_snapshot_bytes: RawBytePolicy::Preserve,
    native_asset_bytes: RawBytePolicy::Preserve,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnsupportedTomlValueKind {
    Float,
    OffsetDateTime,
    LocalDateTime,
    LocalDate,
    LocalTime,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DuplicateDefinition {
    pub pointer: Pointer,
    pub first: SourceLocation,
    pub repeated: SourceLocation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TomlProfileIssue {
    pub kind: UnsupportedTomlValueKind,
    pub location: SourceLocation,
    pub diagnostics: Diagnostics,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizationInput {
    pub source: SourceFile,
    pub kind: DocumentKind,
    pub reader: ReaderSelection,
    pub schemas: SchemaClosure,
    pub budget: ResourceBudget,
}

pub enum NormalizationOutcome {
    Normalized {
        document: Box<ParsedDocument>,
    },
    Duplicate {
        definitions: Vec<DuplicateDefinition>,
        diagnostics: Diagnostics,
    },
    ProfileRejected {
        issues: Vec<TomlProfileIssue>,
        diagnostics: Diagnostics,
    },
    Rejected {
        error: PortError,
    },
}

/// The caller supplies all bytes and the exact reader/schema closure.
pub trait TomlFrontend: Send + Sync {
    /// Bounded classification of supplied bytes only. Normalization still
    /// verifies the actual digest, exact reader profile and schema closure.
    fn identify(
        &self,
        source: &SourceFile,
        budget: &ResourceBudget,
    ) -> Result<DocumentKind, PortError>;
    fn normalize(&self, input: NormalizationInput) -> NormalizationOutcome;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticValidationInput {
    pub documents: Vec<ParsedDocument>,
    pub snapshot: CompilationSnapshot,
    pub budget: ResourceBudget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StaticValidationReport {
    pub layers: Vec<LayerResult>,
    pub diagnostics: Diagnostics,
    pub normalized_recipe: Option<Validated<RecipeIr>>,
}

pub trait StaticSemanticValidator: Send + Sync {
    fn validate(&self, input: StaticValidationInput) -> Result<StaticValidationReport, PortError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssemblyInput {
    pub snapshot: CompilationSnapshot,
    pub recipe: Validated<RecipeIr>,
    pub lowerings: Vec<LoweredOperations>,
    pub writer_attempt: Option<WriterAttemptRef>,
    pub budget: ResourceBudget,
}

pub trait CandidateAssembler: Send + Sync {
    fn assemble(&self, input: AssemblyInput) -> Result<CandidateBundle, PortError>;
}

/// Returns replacement bytes; filesystem CAS is an application/platform operation.
pub trait FormatProvider: Send + Sync {
    fn format(&self, request: FormatRequest) -> Result<FormatReport, PortError>;
}

/// Returns new sources and a paired lock proposal; never mutates originals.
pub trait UpgradeProvider: Send + Sync {
    fn upgrade(&self, request: UpgradeRequest) -> Result<UpgradeReport, PortError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthoringBoundaryFailure {
    InvalidUtf8,
    TomlSyntax,
    DuplicateDefinition,
    UnsupportedTomlValue,
    UnsafeInteger,
    UnknownDocumentKind,
    UnsupportedReader,
    UnsupportedDslVersion,
    UnknownSemanticField,
    ProjectInlineVersion,
    MissingPinnedBytes,
    LockProjectionMismatch,
    SchemaClosureEscape,
    UnsupportedVocabulary,
    InvalidVirtualPath,
    BudgetExceeded,
    DuplicateIdentity,
    UnresolvedReference,
    DependencyCycle,
    TypeMismatch,
    PhaseMismatch,
    ContainerScopeEscape,
    UnsupportedOperation,
    UnsupportedCapability,
    TransactionMismatch,
    MissingObligationMapping,
    WriterRequired,
    WriterAttemptMismatch,
    WriterOutcomeUnknown,
    GeneratedBlobMismatch,
    FormatSemanticChange,
    CommentAttachmentChanged,
    UnsupportedUpgrade,
    LossyUpgrade,
    StaleSourceRevision,
    PublicationUnknown,
}
