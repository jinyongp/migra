//! Development-only generation/checking. Does not execute a migra command.

use migra_contracts::text::{TextPolicy, TextPresentationContext, TextScreenCorpus};
use migra_contracts::{
    AssessmentCaseCorpus, AssessmentPolicy, CommandDiagnostic, DiagnosticFactsDto,
    DiagnosticParameterValue, NextAction, OutputCaseCorpus, OutputDirective, OutputFacts,
    OutputPolicy, ResultEnvelope, TypedFailureFacts, catalog::CatalogSource,
};
use migra_contracts::{
    cli as c, commands as cmd, documents as doc, domain as d, execution as e, foundation as f,
    installer as i, release as r, storage as s,
};
use schemars::schema_for;
use serde_json::{Value, json};
use std::{error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let check = match arguments.as_slice() {
        [] => false,
        [argument] if argument == "--check" => true,
        _ => return Err("usage: export_schemas [--check]".into()),
    };
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schemas");
    let schemas = vec![
        (
            "sqlite-transactional-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::sqlite::Operation))?,
        ),
        (
            "sqlite-migration-file-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::sqlite::MigrationFile))?,
        ),
        (
            "postgresql-migration-files-v1.schema.json",
            serde_json::to_value(schema_for!(migra_contracts::postgres::MigrationFiles))?,
        ),
        (
            "result-envelope-v1.schema.json",
            serde_json::to_value(schema_for!(ResultEnvelope<Value>))?,
        ),
        (
            "command-diagnostic-v1.schema.json",
            serde_json::to_value(schema_for!(CommandDiagnostic))?,
        ),
        (
            "next-action-v1.schema.json",
            serde_json::to_value(schema_for!(NextAction))?,
        ),
        (
            "diagnostic-facts-v1.schema.json",
            serde_json::to_value(schema_for!(DiagnosticFactsDto))?,
        ),
        (
            "diagnostic-parameter-v1.schema.json",
            serde_json::to_value(schema_for!(DiagnosticParameterValue))?,
        ),
        (
            "diagnostic-catalog-v1.schema.json",
            serde_json::to_value(schema_for!(CatalogSource))?,
        ),
        (
            "error-mappings-v1.schema.json",
            serde_json::to_value(schema_for!(
                migra_contracts::error_mapping::ErrorMappingCatalog
            ))?,
        ),
        (
            "failure-scenario-policy-v1.schema.json",
            serde_json::to_value(schema_for!(
                migra_contracts::failure_scenarios::FailureScenarioPolicy
            ))?,
        ),
        (
            "failure-scenarios-v1.schema.json",
            serde_json::to_value(schema_for!(
                migra_contracts::failure_scenarios::FailureScenarioCorpus
            ))?,
        ),
        (
            "assessment-facts-v1.schema.json",
            serde_json::to_value(schema_for!(TypedFailureFacts))?,
        ),
        (
            "assessment-policy-v1.schema.json",
            serde_json::to_value(schema_for!(AssessmentPolicy))?,
        ),
        (
            "assessment-cases-v1.schema.json",
            serde_json::to_value(schema_for!(AssessmentCaseCorpus))?,
        ),
        (
            "output-policy-v1.schema.json",
            serde_json::to_value(schema_for!(OutputPolicy))?,
        ),
        (
            "output-cases-v1.schema.json",
            serde_json::to_value(schema_for!(OutputCaseCorpus))?,
        ),
        (
            "output-facts-v1.schema.json",
            serde_json::to_value(schema_for!(OutputFacts))?,
        ),
        (
            "output-directive-v1.schema.json",
            serde_json::to_value(schema_for!(OutputDirective))?,
        ),
        (
            "text-policy-v1.schema.json",
            serde_json::to_value(schema_for!(TextPolicy))?,
        ),
        (
            "text-screens-v1.schema.json",
            serde_json::to_value(schema_for!(TextScreenCorpus))?,
        ),
        (
            "text-presentation-context-v1.schema.json",
            serde_json::to_value(schema_for!(TextPresentationContext))?,
        ),
        (
            "foundation-v1.schema.json",
            schema_bundle!(
                "Foundation",
                f::ByteString,
                f::JsonPointer,
                f::Timestamp,
                f::ErrorDto,
                f::Observation<Value>,
                f::Page<Value>,
                f::MutationOutcome<Value>,
                migra_contracts::ReconcileKey
            ),
        ),
        (
            "domain-v1.schema.json",
            schema_bundle!(
                "Domain",
                d::RecipeIr,
                d::CandidateManifest,
                d::CandidateBundle,
                d::BoundPlanManifest,
                d::BoundPlanBundle,
                d::RunState,
                d::TransitionEvent,
                d::SquashManifest,
                d::SquashVerificationReport,
                d::SquashCatalogRecord,
                d::ProjectRequestRecord,
                s::StorageEvidence,
                d::CompileAttemptRecord,
                d::DraftRecord,
                d::BuildInputSnapshot,
                migra_contracts::release::RuntimePinIntent,
                s::DocumentEditIntent,
                d::StaticBuildResult,
                d::PlanSetIndex,
                d::PlanOutcome,
                d::BuildOutcome,
                d::ParsedDocument,
                d::CheckReport,
                d::CompileOutcome,
                d::FormatReport,
                d::UpgradeReport,
                d::SourceMapEntry
            ),
        ),
        (
            "documents-v1.schema.json",
            schema_bundle!(
                "AuthoredDocuments",
                doc::AuthoredDocument,
                doc::ProjectDocument,
                doc::ChangeDocument,
                doc::FragmentDocument,
                doc::ValuesDocument,
                doc::TargetsDocument,
                doc::TestSuiteDocument
            ),
        ),
        (
            "execution-v1.schema.json",
            schema_bundle!(
                "Execution",
                e::ExecutionManifest,
                e::AdapterDescriptor,
                e::StdioAdapterPackage,
                e::AuthorizationSnapshot,
                e::Inspection,
                e::AuthorityObservation,
                e::AuthorityBootstrapManifest,
                e::AdoptionEvidence,
                e::ExternalHistoryEvidence,
                e::BootstrapReport,
                e::AdmissionOutcome,
                e::DispatchReport,
                e::EffectObservation,
                e::CancelOutcome,
                e::WriterReport,
                e::RunnerOutcome,
                e::ExecutionOutcome,
                e::WaitOutcome,
                e::SecretMetadata,
                e::AdapterMaterializationOutcome,
                e::InitializeParams,
                e::InitializeResult,
                e::CompileParams,
                e::CompileResult,
                e::InspectParams,
                e::InspectResult,
                e::InvokeParams,
                e::InvokeResult,
                e::ObserveParams,
                e::ObserveResult,
                e::CancelParams,
                e::CancelResult,
                e::AdapterRpcRequest,
                e::AdapterRpcError,
                e::AdapterRpcSuccess<e::InspectResult>,
                e::AdapterRpcSuccess<e::InvokeResult>
            ),
        ),
        (
            "storage-v1.schema.json",
            serde_json::to_value(schema_for!(s::StorageProtocolDocument))?,
        ),
        (
            "release-v1.schema.json",
            schema_bundle!(
                "Release",
                r::ReleaseManifest,
                r::InstallBundle,
                r::TrustSnapshot,
                r::VerifiedReleaseSummary,
                r::InstallationRecord,
                r::SelectionRecord,
                r::InstallOutcome,
                r::CliPin,
                r::BootstrapBinding,
                r::RuntimeVersionData,
                r::CliPinAssessment,
                r::FixedVerificationSummary,
                r::MaterializeOutcome,
                r::ReleasePublicationBinding
            ),
        ),
        (
            "installer-v1.schema.json",
            schema_bundle!(
                "Installer",
                i::InstallerRequest,
                i::InstallerData,
                i::InstallerEnvelope
            ),
        ),
        (
            "commands-v1.schema.json",
            schema_bundle!(
                "CommandDeclarations",
                cmd::CommandSpec,
                cmd::CommandRegistrySource,
                cmd::SchemaDocument,
                cmd::ArtifactDocument
            ),
        ),
        (
            "lock-v1.schema.json",
            serde_json::to_value(schema_for!(cmd::LockDocument))?,
        ),
        ("cli-v1.schema.json", command_bundle()),
    ];
    if !check {
        fs::create_dir_all(&directory)?;
    }
    for (name, schema) in schemas {
        let bytes = format!("{}\n", serde_json::to_string_pretty(&schema)?);
        let path = directory.join(name);
        if check {
            if fs::read(&path)? != bytes.as_bytes() {
                return Err(format!("generated schema differs: {}", path.display()).into());
            }
        } else {
            fs::write(path, bytes)?;
        }
    }
    Ok(())
}

// A bundle shares one definition graph. It does not invent an executable
// document kind; consumers select the exact named definition for their boundary.
macro_rules! schema_bundle {
    ($title:literal, $($ty:ty),+ $(,)?) => {{
        let mut generator = schemars::SchemaGenerator::default();
        let roots: Vec<Value> = vec![$(serde_json::to_value(generator.subschema_for::<$ty>()).unwrap()),+];
        json!({"$schema":"https://json-schema.org/draft/2020-12/schema", "title":$title, "$defs":generator.take_definitions(true), "anyOf":roots})
    }};
}
use schema_bundle;

fn command_bundle() -> Value {
    let mut generator = schemars::SchemaGenerator::default();
    let mut registrations = Vec::new();
    let mut roots = serde_json::Map::new();
    macro_rules! register {
        ($($name:ident [$($path:literal),+] $input:ty => $data:ty;)*) => {$(
            let request = serde_json::to_value(generator.subschema_for::<c::CliRequest<$input>>()).unwrap();
            let response = serde_json::to_value(generator.subschema_for::<ResultEnvelope<$data>>()).unwrap();
            let request_key = concat!("Request_", stringify!($name));
            let response_key = concat!("Result_", stringify!($name));
            roots.insert(request_key.into(), json!({"allOf":[request,{"properties":{"command":{"const":[$($path),+]}}}]}));
            roots.insert(response_key.into(), json!({"allOf":[response,{"properties":{"command":{"const":[$($path),+]}}}]}));
            registrations.push(json!({"command":[$($path),+],"request":{"$ref":format!("#/$defs/{request_key}")},"result":{"$ref":format!("#/$defs/{response_key}")}}));
        )*};
    }
    migra_contracts::for_each_cli_command!(register);
    let mut definitions = generator.take_definitions(true);
    for (key, schema) in roots {
        assert!(
            definitions.insert(key, schema).is_none(),
            "schema name collision"
        );
    }
    let alternatives: Vec<Value> = registrations
        .iter()
        .flat_map(|entry| [entry["request"].clone(), entry["result"].clone()])
        .collect();
    json!({"$schema":"https://json-schema.org/draft/2020-12/schema","title":"CLI v1 command contracts","$defs":definitions,"anyOf":alternatives,"x-migra-commands":registrations})
}
