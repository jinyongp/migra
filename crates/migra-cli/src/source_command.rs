//! Capture and statically check an explicit fragment closure through normal project ownership.
use crate::{
    build_artifacts as objects, build_command, drafts, environment_outcome::Progress,
    initialization_command::Publications,
};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::{ProjectRecordRead, ProjectRecordWrite},
};
use migra_authoring::{composition, toml};
use migra_contracts::{
    self as w, ArtifactRef, ConditionStatus, OpaqueId,
    cli::{CheckResult, DynamicRequirement, GateResult, SourceData, SourceInput, UncheckedLayer},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    documents::{AuthoredDocument, FragmentDocument},
    registry::BuiltinRegistry,
    storage::{ProjectRecordKey, ResourceSubject, SourceEntry, SourcePath, SourceRole},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::local_roots::RegisteredLocalRoots;
use migra_store::management::LocalManagementStore;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const RESULT: &str = "migra.source_composition";

fn key(reference: &OpaqueId) -> ProjectRecordKey {
    ProjectRecordKey::ArtifactNamedRef {
        name: format!("{RESULT}.{}", reference.0),
    }
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::InvalidInput, "source.manifest")
}

pub(crate) async fn compose<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    call: &CallContext,
    source: &SourceInput,
    publications: &Publications,
) -> Result<SourceData, PortError> {
    let SourceInput::File { source_file } = source else {
        return show(registry, stores, call, source, publications).await;
    };
    let operation = StandardScalars
        .identity(format!("source-compose:{}", call.correlation_id.as_str()))
        .map_err(|_| invalid(publications))?;
    let mut progress = Progress::default();
    let input = drafts::path(&source_file.0).ok_or_else(|| invalid(publications))?;
    let first = drafts::capture(
        stores,
        roots,
        call,
        objects::address(&operation, "root", ""),
        vec![drafts::request(
            input.clone(),
            SourceRole::ProjectConfig,
            None,
        )],
        publications,
        &mut progress,
    )
    .await?;
    let [root] = first.entries.as_slice() else {
        return Err(invalid(publications));
    };
    let bytes = drafts::read_entry(stores, root, call, publications).await?;
    let entry = toml::read(&bytes, Default::default()).map_err(|_| invalid(publications))?;
    let mut requests = BTreeMap::new();
    let mut fragments = BTreeMap::new();
    match &entry.document {
        AuthoredDocument::Fragment(_) => {
            insert_authored(
                &mut requests,
                &mut fragments,
                &input,
                bytes,
                entry,
                publications,
            )?;
        }
        AuthoredDocument::Project(project) => {
            if project.project_id.0 != stores.project_id().as_str()
                || !migra_authoring::project::check(project).is_empty()
                || project.sources.len() > 64
            {
                return Err(invalid(publications));
            }
            let root_digest =
                w::codec::domain_digest(SourceRole::ProjectConfig.digest_domain(), &bytes)
                    .map_err(|_| invalid(publications))?;
            requests.insert(
                input.segments.clone(),
                drafts::request(input.clone(), SourceRole::ProjectConfig, Some(root_digest)),
            );
            if !project.sources.is_empty() {
                let declared = project
                    .sources
                    .iter()
                    .map(|item| {
                        let path =
                            drafts::path(&item.file.0).ok_or_else(|| invalid(publications))?;
                        if path == input {
                            return Err(invalid(publications));
                        }
                        Ok(drafts::request(path, SourceRole::Fragment, None))
                    })
                    .collect::<Result<Vec<_>, PortError>>()?;
                let discovery = drafts::capture(
                    stores,
                    roots,
                    call,
                    objects::address(&operation, "authoring", ""),
                    declared,
                    publications,
                    &mut progress,
                )
                .await?;
                for file in discovery.entries {
                    let bytes = drafts::read_entry(stores, &file, call, publications).await?;
                    let entry = toml::read(&bytes, Default::default())
                        .map_err(|_| invalid(publications))?;
                    insert_authored(
                        &mut requests,
                        &mut fragments,
                        &file.path,
                        bytes,
                        entry,
                        publications,
                    )?;
                }
            }
        }
        _ => return Err(invalid(publications)),
    }
    for (segments, fragment) in &fragments {
        for asset in
            std::iter::once(&fragment.document.definition).chain(&fragment.document.predicates)
        {
            let path = drafts::path(&asset.file.0).ok_or_else(|| invalid(publications))?;
            let relative = [segments[..segments.len() - 1].to_vec(), path.segments].concat();
            if let Some(existing) = requests.get(&relative) {
                if existing.role != SourceRole::NativeAsset {
                    return Err(invalid(publications));
                }
            } else {
                requests.insert(
                    relative.clone(),
                    drafts::request(
                        SourcePath { segments: relative },
                        SourceRole::NativeAsset,
                        None,
                    ),
                );
            }
        }
    }
    if requests.len() > 128 {
        return Err(publications.error(ErrorCode::BudgetExceeded, "source.closure-size"));
    }
    let snapshot = drafts::capture(
        stores,
        roots,
        call,
        objects::address(&operation, "source-closure", ""),
        requests.into_values().collect(),
        publications,
        &mut progress,
    )
    .await?;
    let inputs = fragments
        .values()
        .map(|fragment| composition::FragmentInput {
            digest: &fragment.digest,
            document: &fragment.document,
        })
        .collect::<Vec<_>>();
    let checked = composition::check(&inputs);
    let mut by_id = BTreeMap::<String, Vec<ArtifactRef>>::new();
    let mut requirements = BTreeSet::new();
    let mut frozen_fragments = Vec::new();
    let mut source_map = Vec::new();
    for (segments, fragment) in fragments {
        let entry = snapshot
            .entries
            .iter()
            .find(|entry| entry.path.segments == segments)
            .ok_or_else(|| invalid(publications))?;
        let assets = [entry]
            .into_iter()
            .chain(
                std::iter::once(&fragment.document.definition)
                    .chain(&fragment.document.predicates)
                    .map(|payload| {
                        let file =
                            drafts::path(&payload.file.0).ok_or_else(|| invalid(publications))?;
                        let relative =
                            [segments[..segments.len() - 1].to_vec(), file.segments].concat();
                        snapshot
                            .entries
                            .iter()
                            .find(|entry| entry.path.segments == relative)
                            .ok_or_else(|| invalid(publications))
                    })
                    .collect::<Result<Vec<_>, PortError>>()?,
            )
            .map(source_entry)
            .collect::<Vec<_>>();
        let frozen = objects::freeze(
            registry,
            "migra.data",
            serde_json::json!({
                "kind": "migra.normalized_fragment", "version": 1, "document": fragment.normalized,
                "assets": assets, "normalized_digest": fragment.digest,
            }),
            publications,
        )?;
        if std::iter::once(&fragment.document.definition)
            .chain(&fragment.document.predicates)
            .any(|payload| !payload.bindings.is_empty())
        {
            requirements.insert(fragment.document.writer_ref.0.clone());
        }
        by_id
            .entry(fragment.document.source_id.0.clone())
            .or_default()
            .push(frozen.artifact().clone());
        source_map.push(serde_json::json!({
            "id": fragment.document.source_id.0, "path": segments, "locations": fragment.locations,
        }));
        frozen_fragments.push(frozen);
    }
    let source_map = objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({
            "kind": "migra.source_map", "version": 1, "entries": source_map,
        }),
        publications,
    )?;
    let fragment_refs = frozen_fragments
        .iter()
        .map(|item| item.artifact().clone())
        .collect::<Vec<_>>();
    let manifest = objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({
            "kind": "migra.normalized_source", "version": 1, "project_id": stores.project_id().as_str(),
            "snapshot": snapshot.manifest, "fragments": fragment_refs, "source_map": source_map.artifact(),
            "order": checked.order,
        }),
        publications,
    )?;
    let gate = if checked.issues.is_empty() {
        GateResult {
            checks: vec![CheckResult {
                code: "fragment.ownership_and_dependencies".into(),
                status: ConditionStatus::Satisfied,
                subject_ref: manifest.artifact().digest.0.clone(),
                evidence_refs: fragment_refs.clone(),
                diagnostics: vec![],
            }],
            checked_layers: vec![
                "source_snapshot".into(),
                "fragment_ownership".into(),
                "fragment_dependencies".into(),
            ],
            unchecked_layers: vec![UncheckedLayer {
                layer: "writer_semantics".into(),
                reason: "Static composition checks the declared fragment and asset closure.".into(),
            }],
        }
    } else {
        let issues = checked
            .issues
            .iter()
            .map(|issue| {
                let mut evidence = by_id.get(&issue.source).cloned().unwrap_or_default();
                if issue.related != issue.source {
                    evidence.extend(by_id.get(&issue.related).into_iter().flatten().cloned());
                }
                CheckResult {
                    code: issue.kind.code().into(),
                    status: if issue.kind == composition::IssueKind::UnobservedOwnership {
                        ConditionStatus::Unknown
                    } else {
                        ConditionStatus::Unsatisfied
                    },
                    subject_ref: format!("{} / {}", issue.source, issue.related),
                    evidence_refs: evidence,
                    diagnostics: vec![],
                }
            })
            .collect::<Vec<_>>();
        GateResult {
            checks: issues,
            checked_layers: vec!["source_snapshot".into()],
            unchecked_layers: vec![UncheckedLayer {
                layer: "writer_semantics".into(),
                reason: "The checked closure has unresolved or conflicting declarations.".into(),
            }],
        }
    };
    let data = SourceData {
        snapshot_ref: snapshot.manifest,
        fragments: fragment_refs,
        normalized_manifest: manifest.artifact().clone(),
        source_map: source_map.artifact().clone(),
        gate,
        dynamic_requirements: requirements
            .into_iter()
            .map(|writer_id| DynamicRequirement {
                writer_id,
                required_capabilities: vec!["materialize_bound_fragment".into()],
            })
            .collect(),
    };
    let result = objects::freeze(
        registry,
        "migra.data",
        serde_json::json!({
            "kind": RESULT, "version": 1, "project": stores.project_id().as_str(), "data": data,
        }),
        publications,
    )?;
    let index = key(&OpaqueId(manifest.artifact().digest.0.clone()));
    if let Some(replayed) = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: index.clone(),
            ctx: call.clone(),
        })
        .await?
    {
        if replayed.payload == *result.artifact() {
            return Ok(data);
        }
        return Err(publications.error(ErrorCode::Conflict, "source.original-index"));
    }
    let references = [
        data.snapshot_ref.clone(),
        data.normalized_manifest.clone(),
        data.source_map.clone(),
    ]
    .into_iter()
    .chain(data.fragments.iter().cloned())
    .collect::<Vec<_>>();
    for item in frozen_fragments
        .iter()
        .chain([&source_map, &manifest, &result])
    {
        objects::publish(
            stores,
            registry,
            &operation,
            item,
            call,
            publications,
            &mut progress,
        )
        .await?;
    }
    let mut pins = Vec::new();
    for artifact in references.iter().chain([result.artifact()]) {
        pins.push(
            build_command::retain(
                stores,
                &operation,
                artifact,
                call,
                publications,
                &mut progress,
            )
            .await?,
        );
    }
    build_command::effect(
        stores
            .projects
            .compare_put(ProjectRecordWrite {
                operation_id: objects::address(
                    &operation,
                    "source-index",
                    &data.normalized_manifest.digest.0,
                ),
                project_id: stores.project_id().clone(),
                key: index,
                schema: w::raw_core::schema(result.schema()).map_err(|_| invalid(publications))?,
                payload: w::raw_core::artifact(result.artifact())
                    .map_err(|_| invalid(publications))?,
                references: references
                    .into_iter()
                    .map(|artifact| ResourceSubject::Artifact { artifact })
                    .collect(),
                expected: c::ExpectedRevision::Absent,
                runtime_pin_ids: pins,
                ctx: call.clone(),
            })
            .await,
        publications,
        &mut progress,
    )?;
    Ok(data)
}

pub(crate) async fn show<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    call: &CallContext,
    source: &SourceInput,
    publications: &Publications,
) -> Result<SourceData, PortError> {
    let SourceInput::Registered { source_ref } = source else {
        return Err(invalid(publications));
    };
    let row = stores
        .projects
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: key(source_ref),
            ctx: call.clone(),
        })
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "source.retained-closure"))?;
    let corrupted = || publications.error(ErrorCode::IntegrityFailed, "source.retained-closure");
    let ArtifactDocument::Data(value) =
        objects::document(stores, registry, &row.payload, call, publications).await?
    else {
        return Err(corrupted());
    };
    let value = serde_json::to_value(value).map_err(|_| corrupted())?;
    if value["kind"] != RESULT
        || value["version"] != 1
        || value["project"] != stores.project_id().as_str()
    {
        return Err(corrupted());
    }
    let data: SourceData =
        serde_json::from_value(value["data"].clone()).map_err(|_| corrupted())?;
    if data.normalized_manifest.digest.0 != source_ref.0 {
        return Err(corrupted());
    }
    Ok(data)
}

struct Fragment {
    document: FragmentDocument,
    digest: w::Digest,
    normalized: Value,
    locations: Vec<Value>,
}

fn insert_authored(
    requests: &mut BTreeMap<Vec<String>, w::storage::SourceEntryRequest>,
    fragments: &mut BTreeMap<Vec<String>, Fragment>,
    path: &SourcePath,
    bytes: Vec<u8>,
    entry: toml::ReadDocument,
    publications: &Publications,
) -> Result<(), PortError> {
    let role = match entry.document {
        AuthoredDocument::Fragment(document) => {
            let locations = entry
                .source_map
                .into_iter()
                .map(|value| {
                    serde_json::json!({
                        "pointer": value.pointer,
                        "ranges": value.ranges.into_iter().map(|range| serde_json::json!({
                            "byte_start": range.raw_start, "byte_end": range.raw_end,
                            "line": range.line, "column": range.column,
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            fragments.insert(
                path.segments.clone(),
                Fragment {
                    document,
                    digest: entry.canonical.digest,
                    normalized: entry.normalized,
                    locations,
                },
            );
            SourceRole::Fragment
        }
        AuthoredDocument::Change(_) => SourceRole::Change,
        _ => return Err(invalid(publications)),
    };
    let digest =
        w::codec::domain_digest(role.digest_domain(), &bytes).map_err(|_| invalid(publications))?;
    let request = drafts::request(path.clone(), role, Some(digest));
    if requests.insert(path.segments.clone(), request).is_some() {
        return Err(invalid(publications));
    }
    Ok(())
}

fn source_entry(entry: &SourceEntry) -> Value {
    serde_json::json!({"path": entry.path, "blob": entry.blob, "role": entry.role})
}
