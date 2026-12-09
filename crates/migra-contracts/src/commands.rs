//! Static command discovery and strict codec boundaries. No handlers or factories.

use crate::{
    ArtifactRef, CommandDiagnostic, EffectSpec, OutputMode, PermissionSpec, Program, Retry,
    SchemaRef, UInt64Decimal,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandKey {
    pub executable: Program,
    #[cfg_attr(feature = "schema", schemars(length(min = 1), inner(length(min = 1))))]
    pub path: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandSpec {
    pub key: CommandKey,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub api_version: u32,
    pub summary: String,
    pub input: SchemaRef,
    pub output: SchemaRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub event: Option<SchemaRef>,
    pub parameters: Vec<ParameterSpec>,
    #[serde(default)]
    pub default_variants: Vec<DefaultVariant>,
    pub constraints: Vec<InputConstraint>,
    pub effects: Vec<EffectSpec>,
    pub required_permissions: Vec<PermissionSpec>,
    pub required_capabilities: Vec<CapabilityRequirement>,
    pub services: Vec<ServiceRequirement>,
    pub output_modes: Vec<OutputMode>,
    pub completion: Vec<CompletionSpec>,
    pub exits: Vec<ExitCase>,
    pub examples: Vec<CommandExample>,
    pub support: CommandSupport,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ParameterSpec {
    pub field_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub semantic_path: Option<String>,
    #[serde(default)]
    pub alternatives: Vec<ParameterDestination>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub binding: Option<ParameterBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub when: Option<String>,
    pub spelling: ParameterSpelling,
    pub value: ParameterValue,
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub default: Option<DefaultValue>,
    pub source: ParameterSource,
    pub secret: SecretInput,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ParameterSpelling {
    Positional { index: u32, variadic: bool },
    Flag { long: String },
    StructuredOnly,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ParameterValue {
    Scalar { scalar: ScalarType },
    Repeated { item: ScalarType },
    JsonOnly { schema: SchemaRef },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ScalarType {
    pub kind: ScalarKind,
    pub enum_values: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ScalarKind {
    String,
    Bool,
    Uint32,
    Duration,
    Id,
    Revision,
    Path,
    Enum,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "type",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum DefaultValue {
    Bool(bool),
    String(String),
    Uint32(u32),
    EmptyArray,
    /// An object with no fields; a flag that turns on a nested input.
    EmptyObject,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ParameterSource {
    #[default]
    Semantic,
    Presentation,
    Transport,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SecretInput {
    #[default]
    Forbidden,
    ReferenceOnly,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum InputConstraint {
    ExactlyOne {
        paths: Vec<String>,
    },
    AtMostOne {
        paths: Vec<String>,
    },
    Requires {
        if_path: String,
        then_paths: Vec<String>,
    },
    ForbiddenWhen {
        if_path: String,
        forbidden_paths: Vec<String>,
    },
    SemanticCheck {
        code: String,
        description: String,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CapabilityRequirement {
    pub id: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub revision: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub when: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ServiceKind {
    ProjectReader,
    ProjectWriter,
    ArtifactReader,
    ArtifactWriter,
    RuntimeCatalogReader,
    RuntimeCatalogWriter,
    ReleaseVerifier,
    ExplicitNetwork,
    TargetObserver,
    TargetExecutor,
    WriterHost,
    RunnerControl,
    SecretProvider,
}

/// A conditional requirement cannot initialize a provider during static discovery.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ServiceRequirement {
    pub service: ServiceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub when: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CompletionSpec {
    pub parameter: String,
    pub values: Vec<String>,
    pub source: CompletionSource,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CompletionSource {
    StaticOnly,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExitCase {
    #[cfg_attr(feature = "schema", schemars(range(max = 8)))]
    pub code: u8,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub reason_codes: Vec<String>,
    pub retry: Retry,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandExample {
    pub argv: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub request: Option<Box<crate::cli::CommandExampleRequest>>,
    pub expected_contract: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CommandSupport {
    Specified,
    Implemented,
    Verified { evidence: ArtifactRef },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContractId {
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub revision: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CodecLimits {
    pub max_bytes: UInt64Decimal,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub max_depth: u32,
    pub max_items: UInt64Decimal,
}

#[derive(Clone, Debug)]
pub struct DecodeRequest<'a> {
    pub contract: ContractId,
    pub bytes: &'a [u8],
    pub limits: CodecLimits,
}

#[derive(Clone, Debug)]
pub struct Decoded<T> {
    pub value: T,
    pub contract: SchemaRef,
    pub canonical_digest: crate::Digest,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CodecErrorCode {
    InvalidUtf8,
    DuplicateKey,
    TrailingDocument,
    InvalidJson,
    UnknownField,
    MissingField,
    InvalidType,
    InvalidValue,
    UnsupportedContract,
    UnresolvedSchema,
    NoncanonicalValue,
    ResourceLimit,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CodecError {
    pub code: CodecErrorCode,
    pub diagnostics: Vec<CommandDiagnostic>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SchemaDocument {
    pub schema: SchemaRef,
    pub dialect: SchemaDialect,
    /// Base64-encoded exact schema bytes, never a fetch instruction.
    pub bytes: crate::domain::Base64Bytes,
    pub dependencies: Vec<SchemaRef>,
    pub digest_domain: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SchemaDialect {
    #[serde(rename = "2020-12")]
    Draft202012,
}

pub trait CommandRegistry {
    fn lookup(&self, key: &CommandKey, api_version: u32) -> Result<&CommandSpec, CodecError>;
    fn index(&self) -> &[CommandSpec];
    fn schemas(&self) -> Result<Vec<SchemaDocument>, CodecError>;
}

/// Exact input/output association; this declaration is not a command handler.
pub trait CommandContract {
    type Input;
    type Data;
    const PATH: &'static [&'static str];
}

/// Strict offline protocol boundary. Select an exact schema before decoding.
pub trait ContractCodec {
    fn decode_request(
        &self,
        request: DecodeRequest<'_>,
    ) -> Result<Decoded<crate::cli::CommandInput>, CodecError>;
    fn decode_artifact(
        &self,
        request: DecodeRequest<'_>,
    ) -> Result<Decoded<ArtifactDocument>, CodecError>;
    fn decode_installer(
        &self,
        request: DecodeRequest<'_>,
    ) -> Result<Decoded<crate::installer::InstallerRequest>, CodecError>;
    fn encode_result(
        &self,
        command: &CommandKey,
        value: &crate::ResultEnvelope<crate::cli::CommandData>,
    ) -> Result<Vec<u8>, CodecError>;
    /// Validate the same envelope when the caller only needs a text projection.
    fn validate_result(
        &self,
        command: &CommandKey,
        value: &crate::ResultEnvelope<crate::cli::CommandData>,
    ) -> Result<(), CodecError> {
        self.encode_result(command, value).map(|_| ())
    }
    fn encode_installer(
        &self,
        value: &crate::ResultEnvelope<crate::installer::InstallerData>,
    ) -> Result<Vec<u8>, CodecError>;
    /// Before command selection: empty command, no admitted request/data,
    /// invocation-scoped before-dispatch diagnostics and no application effects.
    /// Uses the common result envelope; unrecognized argv is never a command ID.
    fn encode_unselected_result(
        &self,
        value: &crate::ResultEnvelope<crate::cli::CommandData>,
    ) -> Result<Vec<u8>, CodecError>;
    fn canonicalize(
        &self,
        contract: &ContractId,
        value: &TypedDocument,
    ) -> Result<CanonicalDocument, CodecError>;
    fn schema(&self, schema: &SchemaRef) -> Result<SchemaDocument, CodecError>;
}

#[derive(Clone, Debug)]
pub struct CanonicalDocument {
    pub bytes: Vec<u8>,
    pub digest: crate::Digest,
}

/// Complete generated lock bytes. Source/native file snapshots remain owned by
/// SourceSnapshot; dependency assets are fixed by the component/schema/runtime
/// closure below. No host installation, mutable revision, or self digest lives
/// in this content-addressed document.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct LockDocument {
    pub kind: LockDocumentKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub lock_version: u32,
    pub project_id: crate::OpaqueId,
    pub project_config: ProjectConfigPins,
    pub document_profiles: Vec<crate::domain::DocumentProfile>,
    pub compiler: crate::domain::PinnedComponent,
    pub writers: Vec<crate::domain::WriterBinding>,
    pub profiles: Vec<crate::domain::FixedRuntimeProfileRef>,
    pub schemas: crate::domain::SchemaClosure,
    pub operations: Vec<crate::domain::OperationRegistration>,
    /// Initial creation without verified release metadata remains representable;
    /// it does not establish locked execution eligibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub cli: Option<crate::release::CliPin>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum LockDocumentKind {
    #[serde(rename = "migra.lock")]
    Lock,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectConfigPins {
    pub schema_ref: crate::SchemaRef,
    /// This exact manifest and asset closure also fixes normalization defaults.
    pub normalizer_ref: crate::domain::PinnedComponent,
}

/// A schema-selected artifact body. Contract ID and revision are checked before
/// decoding; the untagged carrier adds no new discriminator to stored bytes.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ArtifactDocument {
    ValidationReport(Box<SchemaValidationReport>),
    NamedArtifactRef(Box<crate::storage::NamedArtifactRefRecord>),
    ArtifactIndex(Box<crate::storage::ArtifactIndexRecord>),
    RecoveryResult(Box<crate::cli::RecoveryResultRecord>),
    EnvironmentName(Box<crate::storage::EnvironmentNameIndexRecord>),
    TargetName(Box<crate::storage::TargetNameIndexRecord>),
    BindingName(Box<crate::storage::BindingNameIndexRecord>),
    WorktreeContext(Box<crate::storage::ContextForWorktreeIndexRecord>),
    SourceSnapshot(Box<crate::storage::SourceSnapshotManifest>),
    ProjectRequest(Box<crate::domain::ProjectRequestRecord>),
    ManagementResult(Box<crate::management_result::ManagementResultRecord>),
    StorageEvidence(Box<crate::storage::StorageEvidence>),
    ProjectCatalog(Box<crate::storage::ProjectCatalogDescriptor>),
    ProjectCreation(Box<crate::storage::ProjectCreationReceipt>),
    Operation(Box<crate::domain::Operation>),
    Ir(Box<crate::domain::RecipeIr>),
    Candidate(Box<crate::domain::CandidateManifest>),
    AuthorityBootstrap(Box<crate::execution::AuthorityBootstrapManifest>),
    AdoptionEvidence(Box<crate::execution::AdoptionEvidence>),
    ExternalHistoryEvidence(Box<crate::execution::ExternalHistoryEvidence>),
    Plan(Box<crate::domain::BoundPlanManifest>),
    PlanRecord(Box<crate::cli::PlanRecord>),
    ExecutionManifest(Box<crate::execution::ExecutionManifest>),
    ExecutionRuntimeClosure(Box<crate::execution::ExecutionRuntimeClosure>),
    PostgresPlanObservation(Box<crate::execution::PostgresPlanObservation>),
    SqlitePlanObservation(Box<crate::execution::SqlitePlanObservation>),
    RetainedRun(Box<crate::execution::RetainedRun>),
    PlanRunReceipt(Box<crate::execution::PlanRunReceipt>),
    PlanSet(Box<crate::domain::PlanSetIndex>),
    Lock(Box<LockDocument>),
    Adapter(Box<crate::execution::AdapterDescriptor>),
    StdioAdapterPackage(Box<crate::execution::StdioAdapterPackage>),
    Squash(Box<crate::domain::SquashManifest>),
    SquashRecord(Box<crate::cli::SquashPackageRecord>),
    Release(Box<crate::release::ReleaseManifest>),
    InstallBundle(Box<crate::release::InstallBundle>),
    ExportBundle(Box<crate::cli::ExportBundle>),
    EnvironmentRecord(Box<crate::cli::EnvironmentRecord>),
    DraftRecord(Box<crate::domain::DraftRecord>),
    BuildInput(Box<crate::domain::BuildInputSnapshot>),
    CompileAttempt(Box<crate::domain::CompileAttemptRecord>),
    RuntimePinIntent(Box<crate::release::RuntimePinIntent>),
    DocumentEditIntent(Box<crate::storage::DocumentEditIntent>),
    StaticBuildResult(Box<crate::domain::StaticBuildResult>),
    TargetRecord(Box<crate::cli::TargetRecord>),
    BindingRecord(Box<crate::cli::BindingRecord>),
    ContextRecord(Box<crate::cli::ContextRecord>),
    SourceClosure(Box<crate::domain::SourceClosureProjection>),
    CompiledSource(Box<crate::domain::SourceSnapshot>),
    Compilation(Box<crate::domain::CompilationProjection>),
    MetadataInput(Box<crate::domain::MetadataCandidateInput>),
    Provenance(Box<crate::domain::CompilationProvenance>),
    /// Explicitly selected JSON data, with no inferred reference positions.
    /// The bound operation/type schema performs semantic validation separately.
    Data(Box<crate::domain::PublicValue>),
    Schema(Box<JsonSchemaValue>),
}

/// Raw JSON Schema bytes have a separately selected contract and meta-validation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct JsonSchemaValue(pub serde_json::Value);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SchemaValidationReportKind {
    #[serde(rename = "migra.validation_report")]
    SchemaValidation,
}
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SchemaValidationReport {
    pub kind: SchemaValidationReportKind,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub format_version: u32,
    pub schema: crate::SchemaRef,
    pub subject: crate::ArtifactRef,
    pub validator: crate::domain::PinnedComponent,
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true)))]
    pub schema_documents: Vec<crate::ArtifactRef>,
    /// Only successful validation can issue this report; wire bytes are not proofs.
    #[cfg_attr(feature = "schema", schemars(extend("const" = true)))]
    pub valid: bool,
}

/// Internal canonicalization alternatives, selected by an explicit ContractId.
/// This enum is not a second wire envelope and has no blanket JSON-value case.
#[derive(Clone, Debug, PartialEq)]
pub enum TypedDocument {
    CliRequest(Box<crate::cli::CommandInput>),
    CliResult(Box<crate::ResultEnvelope<crate::cli::CommandData>>),
    InstallerRequest(Box<crate::installer::InstallerRequest>),
    InstallerResult(Box<crate::ResultEnvelope<crate::installer::InstallerData>>),
    Artifact(Box<ArtifactDocument>),
    Authored(Box<crate::documents::AuthoredDocument>),
}

/// Human-authored static declarations use exact contract IDs; generated bundles
/// bind those IDs to the actual schema digest. They cannot invent hash values.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandRegistrySource {
    pub api_version: u32,
    pub support: CommandSupport,
    pub exit_policy: ContractId,
    pub output_policy: ContractId,
    pub example_requests_file: String,
    pub completion_source: CompletionSource,
    pub capability_source: CapabilitySource,
    pub syntax: ArgumentRules,
    pub common_parameters: Vec<ParameterDeclaration>,
    pub parameter_sets: std::collections::BTreeMap<String, Vec<ParameterDeclaration>>,
    pub profiles: std::collections::BTreeMap<String, CommandProfile>,
    pub commands: Vec<CommandDeclaration>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ArgumentRules {
    pub prefix_abbreviations: bool,
    pub auto_correct_dispatch: bool,
    pub short_aliases: bool,
    pub unknown_flags: UnknownFlagPolicy,
    pub repeated_scalar: SemanticDuplicatePolicy,
    pub flag_and_input_same_field: SemanticDuplicatePolicy,
    pub stdin_documents: StdinPolicy,
    pub default_output: OutputMode,
    pub authored_document_format: AuthoredFormat,
    pub default_config: String,
    pub default_lock: String,
    pub inline_config_version_fields: Vec<String>,
    pub environment_names: EnvironmentNamePolicy,
    pub supports_equals: bool,
    pub supports_option_terminator: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum UnknownFlagPolicy {
    Reject,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SemanticDuplicatePolicy {
    RejectEvenIfEqual,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum StdinPolicy {
    ReadOnceNoInteractiveConsumer,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum AuthoredFormat {
    Toml,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum EnvironmentNamePolicy {
    OpaqueCaseSensitiveUnicode,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandProfile {
    pub effects: Vec<EffectSpec>,
    pub permissions: Vec<PermissionSpec>,
    pub services: Vec<ServiceRequirement>,
    pub gate: bool,
    pub mutation: bool,
    pub completion: CompletionContract,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CompletionContract {
    Query,
    Gate,
    DurableAcceptance,
    EffectsAndChecks,
    ServiceTermination,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CapabilitySource {
    StaticDeclarationAndFixedManifestRequirements,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CommandDeclaration {
    pub id: crate::cli::CommandId,
    pub path: Vec<String>,
    pub summary: String,
    pub profile: String,
    pub output_modes: Vec<OutputMode>,
    pub parameter_sets: Vec<String>,
    pub parameters: Vec<ParameterDeclaration>,
    #[serde(default)]
    pub default_variants: Vec<DefaultVariant>,
    pub constraints: Vec<InputConstraint>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ParameterDeclaration {
    pub field_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub semantic_path: Option<String>,
    #[serde(default)]
    pub alternatives: Vec<ParameterDestination>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub binding: Option<ParameterBinding>,
    pub spelling: ParameterSpelling,
    pub kind: ScalarKind,
    #[serde(default)]
    pub enum_values: Vec<String>,
    #[serde(default)]
    pub repeated: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub source: ParameterSource,
    #[serde(default)]
    pub secret: SecretInput,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub default: Option<DefaultValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub when: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ParameterDestination {
    pub when_path: String,
    pub equals: String,
    pub field_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub binding: Option<ParameterBinding>,
}

/// A fixed discriminator default fills an absent tag only. Explicit arguments
/// and typed input take precedence; it never selects a profile or live value.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DefaultVariant {
    pub discriminator_path: String,
    pub variant: String,
}

/// Closed syntax-to-request associations. These declarations perform no parsing,
/// file access, registry lookup, evaluation, or command dispatch. Absent binding
/// means the supplied scalar is copied to the declared destination. Constants
/// apply only when the corresponding argument is explicitly supplied.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ParameterBinding {
    Constant {
        value: DefaultValue,
    },
    WithVariant {
        discriminator_path: String,
        variant: String,
    },
    RegisteredArtifact {},
    TargetsFile {
        discriminator_path: String,
        variant: String,
    },
}
