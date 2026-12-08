//! Development-only generator. Product discovery embeds JSON and never loads TOML.
use migra_contracts::{
    cli::CommandId,
    codec::{canonical_json, schema_slice},
    commands::CommandRegistrySource,
};
use serde_json::{Value, json};
use std::{error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let check = match arguments.as_slice() {
        [] => false,
        [arg] if arg == "--check" => true,
        _ => return Err("usage: export_registry [--check]".into()),
    };
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = fs::read_to_string(root.join("catalog/commands.toml"))?;
    let parsed = taplo::parser::parse(&text);
    if !parsed.errors.is_empty() {
        return Err("Invalid command TOML".into());
    }
    let dom = parsed.into_dom();
    dom.validate().map_err(|_| "Invalid command declarations")?;
    let source: CommandRegistrySource = serde_json::from_value(serde_json::to_value(dom)?)?;
    let cli: Value = serde_json::from_slice(&fs::read(root.join("schemas/cli-v1.schema.json"))?)?;
    let mut schemas = vec![];
    let mut bindings = vec![];
    for command in &source.commands {
        let id = serde_json::to_value(command.id)?
            .as_str()
            .ok_or("Non-string command id")?
            .to_owned();
        let mut refs = vec![];
        for (direction, prefix) in [("request", "Request"), ("result", "Result")] {
            let definition = format!("{prefix}_{:?}", command.id);
            let document = schema_slice(&cli, &definition)
                .map_err(|e| format!("Schema closure: {:?}", e.code))?;
            let domain = "migra/schema/1/jcs-rfc8785-v1";
            let canonical = canonical_json(domain, &document)
                .map_err(|e| format!("Schema canonicalization: {:?}", e.code))?;
            let reference = json!({"id":format!("migra.{direction}.{id}"),"revision":1,"digest":canonical.digest});
            schemas.push(json!({"reference":reference,"domain":domain,"definition":definition,"source":"cli"}));
            refs.push(reference);
        }
        let mut binding = json!({"id":command.id,"request":refs[0],"result":refs[1]});
        if command.id == CommandId::RunEvents {
            let document = schema_slice(&cli, "RunEvent")
                .map_err(|e| format!("Event schema: {:?}", e.code))?;
            let domain = "migra/schema/1/jcs-rfc8785-v1";
            let canonical = canonical_json(domain, &document)
                .map_err(|e| format!("Event schema: {:?}", e.code))?;
            let reference = json!({"id":"migra.run_event","revision":1,"digest":canonical.digest});
            schemas.push(json!({"reference":reference,"domain":domain,"definition":"RunEvent","source":"cli"}));
            binding["event"] = reference;
        }
        bindings.push(binding);
    }
    let artifacts: Value =
        serde_json::from_slice(&fs::read(root.join("schemas/commands-v1.schema.json"))?)?;
    let installer: Value =
        serde_json::from_slice(&fs::read(root.join("schemas/installer-v1.schema.json"))?)?;
    let documents: Value =
        serde_json::from_slice(&fs::read(root.join("schemas/documents-v1.schema.json"))?)?;
    for (kind, definition, source, document) in [
        (
            "migra.provenance",
            "CompilationProvenance",
            "artifact",
            &artifacts,
        ),
        (
            "migra.metadata_input",
            "MetadataCandidateInput",
            "artifact",
            &artifacts,
        ),
        (
            "migra.source_closure",
            "SourceClosureProjection",
            "artifact",
            &artifacts,
        ),
        ("migra.source", "SourceSnapshot", "artifact", &artifacts),
        (
            "migra.compilation",
            "CompilationProjection",
            "artifact",
            &artifacts,
        ),
        ("migra.schema", "JsonSchemaValue", "artifact", &artifacts),
        (
            "migra.validation_report",
            "SchemaValidationReport",
            "artifact",
            &artifacts,
        ),
        ("migra.data", "PublicValue", "artifact", &artifacts),
        (
            "migra.artifact_ref",
            "NamedArtifactRefRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.artifact_index",
            "ArtifactIndexRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.recovery_result",
            "RecoveryResultRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.environment_name",
            "EnvironmentNameIndexRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.target_name",
            "TargetNameIndexRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.binding_name",
            "BindingNameIndexRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.worktree_context",
            "ContextForWorktreeIndexRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.source_snapshot",
            "SourceSnapshotManifest",
            "artifact",
            &artifacts,
        ),
        (
            "migra.project_request",
            "ProjectRequestRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.management_result",
            "ManagementResultRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.storage_evidence",
            "StorageEvidence",
            "artifact",
            &artifacts,
        ),
        ("migra.operation", "Operation", "artifact", &artifacts),
        (
            "migra.project_catalog",
            "ProjectCatalogDescriptor",
            "artifact",
            &artifacts,
        ),
        (
            "migra.project_creation",
            "ProjectCreationReceipt",
            "artifact",
            &artifacts,
        ),
        ("migra.ir", "RecipeIr", "artifact", &artifacts),
        (
            "migra.candidate",
            "CandidateManifest",
            "artifact",
            &artifacts,
        ),
        (
            "migra.authority_bootstrap",
            "AuthorityBootstrapManifest",
            "artifact",
            &artifacts,
        ),
        (
            "migra.adoption_evidence",
            "AdoptionEvidence",
            "artifact",
            &artifacts,
        ),
        (
            "migra.external_history_evidence",
            "ExternalHistoryEvidence",
            "artifact",
            &artifacts,
        ),
        ("migra.plan", "BoundPlanManifest", "artifact", &artifacts),
        ("migra.plan_record", "PlanRecord", "artifact", &artifacts),
        (
            "migra.postgres_plan_observation",
            "PostgresPlanObservation",
            "artifact",
            &artifacts,
        ),
        (
            "migra.sqlite_plan_observation",
            "SqlitePlanObservation",
            "artifact",
            &artifacts,
        ),
        ("migra.retained_run", "RetainedRun", "artifact", &artifacts),
        (
            "migra.document_edit_intent",
            "DocumentEditIntent",
            "artifact",
            &artifacts,
        ),
        (
            "migra.plan_run_receipt",
            "PlanRunReceipt",
            "artifact",
            &artifacts,
        ),
        (
            "migra.execution",
            "ExecutionManifest",
            "artifact",
            &artifacts,
        ),
        (
            "migra.runtime_closure",
            "ExecutionRuntimeClosure",
            "artifact",
            &artifacts,
        ),
        ("migra.plan_set", "PlanSetIndex", "artifact", &artifacts),
        ("migra.lock", "LockDocument", "artifact", &artifacts),
        ("migra.adapter", "AdapterDescriptor", "artifact", &artifacts),
        (
            "migra.stdio_adapter_package",
            "StdioAdapterPackage",
            "artifact",
            &artifacts,
        ),
        ("migra.squash", "SquashManifest", "artifact", &artifacts),
        (
            "migra.squash_record",
            "SquashPackageRecord",
            "artifact",
            &artifacts,
        ),
        ("migra.draft", "DraftRecord", "artifact", &artifacts),
        (
            "migra.build_input",
            "BuildInputSnapshot",
            "artifact",
            &artifacts,
        ),
        (
            "migra.compile_attempt",
            "CompileAttemptRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.runtime_pin_intent",
            "RuntimePinIntent",
            "artifact",
            &artifacts,
        ),
        (
            "migra.static_build_result",
            "StaticBuildResult",
            "artifact",
            &artifacts,
        ),
        ("migra.release", "ReleaseManifest", "artifact", &artifacts),
        (
            "migra.install_bundle",
            "InstallBundle",
            "artifact",
            &artifacts,
        ),
        (
            "migra.export_bundle",
            "ExportBundle",
            "artifact",
            &artifacts,
        ),
        (
            "migra.environment_record",
            "EnvironmentRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.target_record",
            "TargetRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.binding_record",
            "BindingRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.context_record",
            "ContextRecord",
            "artifact",
            &artifacts,
        ),
        (
            "migra.installer.request",
            "InstallerRequest",
            "installer",
            &installer,
        ),
        (
            "migra.installer.result",
            "InstallerEnvelope",
            "installer",
            &installer,
        ),
        ("migra.project", "ProjectDocument", "documents", &documents),
        (
            "migra.fragment",
            "FragmentDocument",
            "documents",
            &documents,
        ),
        ("migra.change", "ChangeDocument", "documents", &documents),
        (
            "migra.test_suite",
            "TestSuiteDocument",
            "documents",
            &documents,
        ),
        ("migra.values", "ValuesDocument", "documents", &documents),
        ("migra.targets", "TargetsDocument", "documents", &documents),
    ] {
        let sliced = schema_slice(document, definition)
            .map_err(|e| format!("Artifact schema: {:?}", e.code))?;
        let domain = "migra/schema/1/jcs-rfc8785-v1";
        let canonical = canonical_json(domain, &sliced)
            .map_err(|e| format!("Artifact schema: {:?}", e.code))?;
        schemas.push(json!({"reference":{"id":kind,"revision":1,"digest":canonical.digest},"domain":domain,"definition":definition,"source":source}));
    }
    if !source.commands.iter().any(|c| c.id == CommandId::Version) {
        return Err("Missing version binding".into());
    }
    let policy_text = fs::read_to_string(root.join("policy/assessment-rules.toml"))?;
    let policy_parsed = taplo::parser::parse(&policy_text);
    if !policy_parsed.errors.is_empty() {
        return Err("Invalid assessment TOML".into());
    }
    let policy_dom = policy_parsed.into_dom();
    policy_dom
        .validate()
        .map_err(|_| "Invalid assessment declarations")?;
    let policy: Value = serde_json::to_value(policy_dom)?;
    let output_text = fs::read_to_string(root.join("policy/output-rules.toml"))?;
    let output_parsed = taplo::parser::parse(&output_text);
    if !output_parsed.errors.is_empty() {
        return Err("Invalid output policy TOML".into());
    }
    let output_dom = output_parsed.into_dom();
    output_dom
        .validate()
        .map_err(|_| "Invalid output policy declarations")?;
    let output: migra_contracts::OutputPolicy =
        serde_json::from_value(serde_json::to_value(output_dom)?)?;
    migra_contracts::output_policy::OutputPolicyEngine::new(output.clone())
        .map_err(|_| "Unsafe output policy")?;
    let bytes = serde_json::to_vec_pretty(
        &json!({"source":source,"schemas":schemas,"bindings":bindings,"assessment":policy,"output":output}),
    )?;
    let mut bytes = bytes;
    bytes.push(b'\n');
    let path = root.join("catalog/registry.json");
    if check {
        if fs::read(&path)? != bytes {
            return Err("Registry bundle differs; run devtools run generate:registry".into());
        }
    } else {
        fs::write(path, bytes)?;
    }
    let text = fs::read_to_string(root.join("policy/text-rules.toml"))?;
    let parsed = taplo::parser::parse(&text);
    if !parsed.errors.is_empty() {
        return Err("Invalid text policy TOML".into());
    }
    let dom = parsed.into_dom();
    dom.validate()
        .map_err(|_| "Invalid text policy declarations")?;
    let policy: migra_contracts::text::TextPolicy =
        serde_json::from_value(serde_json::to_value(dom)?)?;
    let mut bytes = serde_json::to_vec_pretty(&policy)?;
    bytes.push(b'\n');
    let path = root.join("catalog/text-policy.json");
    if check {
        if fs::read(path)? != bytes {
            return Err("Text policy differs; run devtools run generate:registry".into());
        }
    } else {
        fs::write(path, bytes)?;
    }
    let text = fs::read_to_string(root.join("catalog/diagnostics.toml"))?;
    let parsed = taplo::parser::parse(&text);
    if !parsed.errors.is_empty() {
        return Err("Invalid diagnostic TOML".into());
    }
    let dom = parsed.into_dom();
    dom.validate()
        .map_err(|_| "Invalid diagnostic declarations")?;
    let catalog: migra_contracts::catalog::CatalogSource =
        serde_json::from_value(serde_json::to_value(dom)?)?;
    let mut bytes = serde_json::to_vec_pretty(&catalog)?;
    bytes.push(b'\n');
    let path = root.join("catalog/diagnostics.json");
    if check {
        if fs::read(&path)? != bytes {
            return Err("Diagnostic bundle differs; run devtools run generate:registry".into());
        }
    } else {
        fs::write(path, bytes)?;
    }
    Ok(())
}
