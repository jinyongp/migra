use crate::{build_artifacts, drafts, initialization_command::Publications};
use migra_app::foundation::{CallContext, PortError};
use migra_authoring::{
    SchemaValidationBytes,
    frontend::BuiltinTomlFrontend,
    lowering::{FixedInputs, FixedPayload},
    static_compile::{self, FrozenChange, FrozenFile, StaticCandidate},
    toml,
};
use migra_contracts::{
    self as w,
    cli::{BuildInput, ValuesInput},
    documents::{AuthoredDocument, ProjectDocument, SourceStep},
    storage::{CapturedSourceSnapshot, SourceEntry, SourceRole},
};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use migra_store::management::LocalManagementStore;
use std::collections::BTreeMap;

pub fn entry(snapshot: &CapturedSourceSnapshot, role: SourceRole) -> Option<&SourceEntry> {
    let mut entries = snapshot.entries.iter().filter(|entry| entry.role == role);
    let entry = entries.next()?;
    entries.next().is_none().then_some(entry)
}

pub async fn project(
    stores: &LocalManagementStore,
    snapshot: &CapturedSourceSnapshot,
    call: &CallContext,
    publications: &Publications,
) -> Result<ProjectDocument, PortError> {
    let invalid = || publications.error(c::ErrorCode::InvalidInput, "build.project-config");
    let source = entry(snapshot, SourceRole::ProjectConfig).ok_or_else(invalid)?;
    let bytes = drafts::read_entry(stores, source, call, publications).await?;
    let parsed = toml::read(&bytes, Default::default()).map_err(|_| invalid())?;
    let AuthoredDocument::Project(project) = parsed.document else {
        return Err(invalid());
    };
    if project.project_id.0 != stores.project_id().as_str()
        || project.store_ref.0 != "local"
        || !migra_authoring::project::check(&project).is_empty()
    {
        return Err(invalid());
    }
    Ok(project)
}

pub fn graph(
    project: &ProjectDocument,
    source: &SourceEntry,
    requested: Option<&w::OpaqueId>,
    publications: &Publications,
) -> Result<w::OpaqueId, PortError> {
    let path = source.path.segments.join("/");
    let mut choices = project.graphs.iter().filter(|graph| {
        requested.is_none_or(|id| id == &graph.id)
            && project
                .sources
                .iter()
                .any(|item| item.file.0 == path && graph.source_refs.contains(&item.id))
    });
    let selected = choices.next();
    match (selected, choices.next()) {
        (Some(graph), None) => Ok(graph.id.clone()),
        _ => Err(publications.error(c::ErrorCode::InvalidInput, "build.graph-selection")),
    }
}

pub async fn compile(
    stores: &LocalManagementStore,
    snapshot: &CapturedSourceSnapshot,
    graph_id: &w::OpaqueId,
    base_candidate: Option<&w::ArtifactRef>,
    request: &BuildInput,
    mut call: CallContext,
    publications: &Publications,
) -> Result<StaticCandidate, PortError> {
    let malformed = || publications.error(c::ErrorCode::IntegrityFailed, "build.fixed-input");
    for (name, limit) in [
        ("schema.bytes", 16_777_216),
        ("schema.documents", 128),
        ("schema.nodes", 65_536),
        ("schema.depth", 64),
        ("schema.regex_backtracks", 1000),
        ("schema.report_bytes", 65_536),
        ("compiler.bytes", 16_777_216),
        ("compiler.objects", 256),
        ("source.files", 128),
        ("source.bytes", 1_048_576),
        ("source.file_bytes", 1_048_576),
        ("authoring.nodes", 65_536),
        ("authoring.depth", 64),
        ("authoring.string_bytes", 262_144),
        ("authoring.steps", 4096),
    ] {
        call.budget.limits.insert(
            StandardScalars.name(name.into()).expect("fixed budget"),
            limit,
        );
    }
    let source = entry(snapshot, SourceRole::Change).ok_or_else(malformed)?;
    let lock_entry = entry(snapshot, SourceRole::Lock).ok_or_else(malformed)?;
    let lock_bytes = drafts::read_entry(stores, lock_entry, &call, publications).await?;
    let lock_value = w::codec::parse_json(&lock_bytes, &build_artifacts::limits())
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "build.lock-document"))?;
    let lock: w::commands::LockDocument = serde_json::from_value(lock_value)
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "build.lock-document"))?;
    let lock_reference = w::ArtifactRef {
        kind: "migra.lock".into(),
        format_revision: 1,
        digest: w::codec::domain_digest("migra/lock/1/jcs-rfc8785-v1", &lock_bytes)
            .map_err(|_| malformed())?,
        byte_length: w::UInt64Decimal(lock_bytes.len().to_string()),
    };
    let frontend =
        BuiltinTomlFrontend::for_version(&lock.project_config.normalizer_ref.version, |_| {
            publications.error(c::ErrorCode::InvalidInput, "build.change-document")
        })
        .map_err(|_| malformed())?;
    let lock = w::raw_core::lock(
        &lock,
        &lock_reference,
        &lock_bytes,
        &lock_entry.source_revision,
        frontend.reader(),
    )
    .map_err(|_| publications.error(c::ErrorCode::Conflict, "build.lock-profile"))?;
    if &lock.project_id != stores.project_id() {
        return Err(publications.error(c::ErrorCode::Conflict, "build.lock-project"));
    }
    let (compiler, compiler_bytes) =
        migra_authoring::compiler::builtin_descriptor_for(&lock.compiler.version);
    if lock.compiler != compiler {
        return Err(publications.error(c::ErrorCode::Unsupported, "build.compiler-pin"));
    }
    let mut fixed = frontend.fixed_bytes();
    fixed.push(compiler_bytes);
    if let Some(base) = base_candidate {
        let bytes = build_artifacts::read(stores, base, &call, publications).await?;
        let manifest: w::domain::CandidateManifest =
            serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        if base.kind != "migra.candidate"
            || manifest.lock != lock_reference
            || !matches!(&manifest.context, w::domain::CandidateContext::Graph { project_id, graph_id: graph }
                if project_id.0 == stores.project_id().as_str() && graph == graph_id)
        {
            return Err(publications.error(c::ErrorCode::Conflict, "build.base-candidate"));
        }
        fixed.push(SchemaValidationBytes {
            reference: w::raw_core::artifact(base).map_err(|_| malformed())?,
            bytes,
        });
    }
    for item in &lock.schemas.documents {
        if fixed.iter().all(|object| object.reference != item.artifact) {
            let reference =
                w::semantic_json::artifact_ref(&item.artifact).map_err(|_| malformed())?;
            let bytes = build_artifacts::read(stores, &reference, &call, publications).await?;
            fixed.push(SchemaValidationBytes {
                reference: item.artifact.clone(),
                bytes,
            });
        }
    }
    let mut lowering = FixedInputs::default();
    for schema in &lock.schemas.roots {
        if lowering
            .schemas
            .insert(schema.id.as_str().into(), schema.clone())
            .is_some()
        {
            return Err(publications.error(c::ErrorCode::Conflict, "build.schema-identity"));
        }
    }
    for operation in &lock.operations {
        lowering.operations.insert(
            (operation.r#type.as_str().into(), operation.version.get()),
            operation.clone(),
        );
    }
    let bytes = drafts::read_entry(stores, source, &call, publications).await?;
    let parsed = toml::read(&bytes, Default::default())
        .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "build.change-document"))?;
    let AuthoredDocument::Change(change) = parsed.document else {
        return Err(malformed());
    };
    let native_files = snapshot
        .entries
        .iter()
        .filter(|entry| entry.role == SourceRole::NativeAsset);
    let mut assets = BTreeMap::new();
    for asset in native_files {
        let bytes = drafts::read_entry(stores, asset, &call, publications).await?;
        let Some(relative) = asset
            .path
            .segments
            .strip_prefix(&source.path.segments[..source.path.segments.len() - 1])
        else {
            return Err(malformed());
        };
        assets.insert(relative.join("/"), (asset, bytes));
    }
    // Typed static operations take their payload contract from the locked
    // operation registration. No file extension or source text selects a schema.
    let mut operations = Vec::new();
    for step in &change.steps {
        match step {
            SourceStep::Invoke { operation, .. } => operations.push(operation),
            SourceStep::Atomic { steps, .. } => {
                operations.extend(steps.iter().filter_map(|step| match step {
                    w::documents::SourceLeafStep::Invoke { operation, .. } => Some(operation),
                    _ => None,
                }))
            }
            _ => {}
        }
    }
    for operation in operations {
        let op = lowering
            .operations
            .get(&(operation.operation_type.0.clone(), operation.version))
            .ok_or_else(|| publications.error(c::ErrorCode::Unsupported, "build.operation-pin"))?;
        let (path, bytes) = assets
            .get(&operation.payload.file.0)
            .ok_or_else(|| publications.error(c::ErrorCode::InvalidInput, "build.payload-file"))?;
        let json = w::codec::parse_json(bytes, &build_artifacts::limits())
            .map_err(|_| publications.error(c::ErrorCode::InvalidInput, "build.payload-json"))?;
        let doc = w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &json)
            .map_err(|_| malformed())?;
        let reference = w::raw_core::artifact(&w::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: doc.digest,
            byte_length: w::UInt64Decimal(doc.bytes.len().to_string()),
        })
        .map_err(|_| malformed())?;
        let payload = FixedPayload {
            template: reference.clone(),
            schema: op.payload_schema.clone(),
        };
        if lowering
            .payloads
            .insert(operation.payload.file.0.clone(), payload.clone())
            .is_some_and(|prior| prior.schema != payload.schema)
        {
            return Err(publications.error(c::ErrorCode::Conflict, "build.payload-schema"));
        }
        fixed.push(SchemaValidationBytes {
            reference,
            bytes: doc.bytes,
        });
        debug_assert_eq!(path.role, SourceRole::NativeAsset);
    }
    let invalid_values = || publications.error(c::ErrorCode::InvalidInput, "build.parameters");
    let values = match &request.params {
        Some(ValuesInput::Inline { values }) => values.entries.clone(),
        Some(ValuesInput::File { .. }) => {
            let values_entry = entry(snapshot, SourceRole::Values).ok_or_else(malformed)?;
            let bytes = drafts::read_entry(stores, values_entry, &call, publications).await?;
            let parsed = toml::read(&bytes, Default::default()).map_err(|_| invalid_values())?;
            let AuthoredDocument::Values(values) = parsed.document else {
                return Err(invalid_values());
            };
            values
                .values
                .into_iter()
                .map(|(name, value)| {
                    let declared = change
                        .inputs
                        .iter()
                        .find(|input| input.name.0 == name)
                        .ok_or_else(invalid_values)?;
                    let schema = lowering
                        .schemas
                        .get(&declared.value_type.schema.0)
                        .ok_or_else(invalid_values)?;
                    Ok(w::domain::CompileInput {
                        name: w::domain::Name(name),
                        r#type: w::domain::TypeRef {
                            schema: w::semantic_json::schema_ref(schema)
                                .map_err(|_| invalid_values())?,
                            pointer: declared.value_type.pointer.clone(),
                        },
                        value,
                    })
                })
                .collect::<Result<Vec<_>, PortError>>()?
        }
        None => vec![],
    };
    let mut budget = w::raw_core::ValueBudget {
        nodes: 10_000,
        max_depth: 64,
        string_bytes: 1_048_576,
    };
    let build_inputs = values
        .iter()
        .map(|value| w::raw_core::compile_input(value, &mut budget).map_err(|_| invalid_values()))
        .collect::<Result<Vec<_>, _>>()?;
    let path = |file: &SourceEntry| {
        StandardScalars
            .virtual_path(file.path.segments.join("/"))
            .map_err(|_| malformed())
    };
    let mut files = vec![FrozenFile {
        path: path(source)?,
        role: c::SourceRole::Document,
        bytes,
    }];
    for (_, (file, bytes)) in assets {
        files.push(FrozenFile {
            path: path(file)?,
            role: c::SourceRole::Native,
            bytes,
        });
    }
    static_compile::compile(
        &frontend,
        static_compile::StaticCompileRequest {
            reader: frontend.reader().clone(),
            change: FrozenChange {
                entry: path(source)?,
                files,
                source_revision: w::raw_core::revision(&source.source_revision)
                    .map_err(|_| malformed())?,
                lock,
                graph_id: w::raw_core::identity(graph_id).map_err(|_| malformed())?,
                build_inputs,
                base_candidate: base_candidate
                    .map(w::raw_core::artifact)
                    .transpose()
                    .map_err(|_| malformed())?,
            },
            fixed,
            lowering: &lowering,
            context: call,
        },
        |diagnostics| {
            if diagnostics.is_empty() {
                Ok(vec![])
            } else {
                Err(w::semantic_json::SemanticBridgeError::Unrepresentable)
            }
        },
        |failure| {
            use migra_authoring::AuthoringBoundaryFailure as F;
            let code = match failure.kind {
                F::BudgetExceeded => c::ErrorCode::BudgetExceeded,
                F::MissingPinnedBytes => c::ErrorCode::Unavailable,
                F::UnsupportedOperation | F::UnsupportedReader => c::ErrorCode::Unsupported,
                _ => c::ErrorCode::InvalidInput,
            };
            publications.error(code, "build.compile")
        },
        |error| {
            let code = match error.code {
                c::DomainViolationCode::BudgetExceeded => c::ErrorCode::BudgetExceeded,
                c::DomainViolationCode::MissingFixedBytes => c::ErrorCode::Unavailable,
                c::DomainViolationCode::DigestMismatch => c::ErrorCode::IntegrityFailed,
                _ => c::ErrorCode::InvalidInput,
            };
            publications.error(code, "build.compilation-input")
        },
    )
}
