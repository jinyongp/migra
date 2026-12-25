//! Strict-admitted DTOs to raw core values. No Validated value, authority,
//! runtime handle, schema attestation or execution eligibility is created here.
use crate::{self as w, codec::CodecFailure, commands::CodecErrorCode, domain as d, semantic_json};
use migra_core::{self as c, ScalarSemantics, StandardScalars};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
#[path = "raw_core/tests.rs"]
mod tests;
type Result<T> = std::result::Result<T, CodecFailure>;
#[path = "raw_core/execution.rs"]
mod execution;
pub use execution::{operation, step};
#[path = "raw_core/execution_records.rs"]
pub(crate) mod execution_records;
pub use execution_records::{admission_record, bootstrap_record, effect_ticket, inspection_target};
#[path = "raw_core/execution_reports.rs"]
pub(crate) mod execution_reports;
pub use execution_reports::{dispatch_report, effect_observation};
#[path = "raw_core/recipe.rs"]
mod recipe;
pub use recipe::{bytes as base64, plan_intent, plan_selection, recipe, source};
#[path = "raw_core/plan.rs"]
mod plan;
pub use plan::{binding_identity, bound_plan, condition, evidence, import_diagnostics, obligation};
fn invalid<T>(_: T) -> CodecFailure {
    CodecErrorCode::InvalidValue.into()
}
fn exhausted() -> CodecFailure {
    CodecErrorCode::ResourceLimit.into()
}
pub fn identity<Tag>(value: &w::OpaqueId) -> Result<c::Id<Tag>> {
    StandardScalars.identity(value.0.clone()).map_err(invalid)
}
pub fn name(value: &d::Name) -> Result<c::Name> {
    StandardScalars.name(value.0.clone()).map_err(invalid)
}
pub fn pointer(value: &d::Pointer) -> Result<c::Pointer> {
    StandardScalars.pointer(value.0.clone()).map_err(invalid)
}
pub fn revision(value: &w::Revision) -> Result<c::Revision> {
    StandardScalars.revision(value.0.clone()).map_err(invalid)
}
pub fn unsigned(value: &w::UInt64Decimal) -> Result<u64> {
    let value = &value.0;
    if value.is_empty()
        || value.len() > 20
        || !value.bytes().all(|byte| byte.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(invalid(()));
    }
    value.parse().map_err(invalid)
}
/// The digest domain is explicit because a bare wire SHA256 does not carry it.
pub fn digest(value: &w::Digest, domain: &str) -> Result<c::Digest> {
    let value = value
        .0
        .strip_prefix("sha256:")
        .filter(|value| value.len() == 64)
        .ok_or_else(|| invalid(()))?;
    let mut bytes = [0; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hex = |byte| match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err(invalid(())),
        };
        bytes[index] = hex(pair[0])? * 16 + hex(pair[1])?;
    }
    StandardScalars
        .digest(
            StandardScalars.name(domain.into()).map_err(invalid)?,
            c::DigestAlgorithm::Sha256,
            bytes,
        )
        .map_err(invalid)
}
pub fn artifact(value: &w::ArtifactRef) -> Result<c::ArtifactRef> {
    let kind = value
        .kind
        .strip_prefix("migra.")
        .filter(|kind| !kind.is_empty())
        .ok_or_else(|| invalid(()))?;
    Ok(c::ArtifactRef {
        kind: StandardScalars.name(value.kind.clone()).map_err(invalid)?,
        format_revision: StandardScalars
            .positive_int(value.format_revision)
            .map_err(invalid)?,
        digest: digest(
            &value.digest,
            &format!("migra/{kind}/{}/jcs-rfc8785-v1", value.format_revision),
        )?,
        byte_length: unsigned(&value.byte_length)?,
    })
}
pub fn blob(value: &w::BlobRef) -> Result<c::BlobRef> {
    Ok(c::BlobRef {
        digest: digest(&value.digest, "migra/blob/1/raw-sha256")?,
        byte_length: unsigned(&value.byte_length)?,
    })
}
pub fn schema(value: &w::SchemaRef) -> Result<c::SchemaRef> {
    Ok(c::SchemaRef {
        id: StandardScalars.name(value.id.clone()).map_err(invalid)?,
        revision: StandardScalars
            .positive_int(value.revision)
            .map_err(invalid)?,
        digest: digest(&value.digest, "migra/schema/1/jcs-rfc8785-v1")?,
    })
}
pub fn type_ref(value: &d::TypeRef) -> Result<c::TypeRef> {
    Ok(c::TypeRef {
        schema: schema(&value.schema)?,
        pointer: pointer(&value.pointer)?,
    })
}
pub fn runtime_profile(value: &d::FixedRuntimeProfileRef) -> Result<c::RuntimeProfileRef> {
    Ok(c::RuntimeProfileRef {
        adapter_id: identity(&value.adapter_id)?,
        descriptor: artifact(&value.descriptor)?,
        profile_id: identity(&value.profile_id)?,
        runtime_manifest: artifact(&value.runtime_manifest)?,
    })
}
pub fn component(value: &d::PinnedComponent) -> Result<c::PinnedComponent> {
    Ok(c::PinnedComponent {
        id: name(&value.id)?,
        version: value.version.clone(),
        manifest: artifact(&value.manifest)?,
        assets: value.assets.iter().map(entry).collect::<Result<_>>()?,
    })
}
fn entry(value: &d::ArtifactEntry) -> Result<c::ArtifactEntry> {
    Ok(c::ArtifactEntry {
        name: name(&value.name)?,
        artifact: artifact(&value.artifact)?,
    })
}
fn unique<T: Ord>(values: impl Iterator<Item = Result<T>>) -> Result<BTreeSet<T>> {
    let mut output = BTreeSet::new();
    for value in values {
        if !output.insert(value?) {
            return Err(invalid(()));
        }
    }
    Ok(output)
}
pub fn schema_closure(value: &d::SchemaClosure) -> Result<c::SchemaClosure> {
    Ok(c::SchemaClosure {
        roots: value.roots.iter().map(schema).collect::<Result<_>>()?,
        documents: value.documents.iter().map(entry).collect::<Result<_>>()?,
        supported_vocabularies: unique(value.supported_vocabularies.iter().cloned().map(Ok))?,
    })
}
pub fn document_kind(value: d::DocumentKind) -> c::DocumentKind {
    match value {
        d::DocumentKind::Project => c::DocumentKind::Project,
        d::DocumentKind::Fragment => c::DocumentKind::Fragment,
        d::DocumentKind::Change => c::DocumentKind::Change,
        d::DocumentKind::TestSuite => c::DocumentKind::TestSuite,
        d::DocumentKind::Values => c::DocumentKind::Values,
        d::DocumentKind::Targets => c::DocumentKind::Targets,
    }
}
pub fn document_profile(value: &d::DocumentProfile) -> Result<c::DocumentProfile> {
    Ok(c::DocumentProfile {
        kind: document_kind(value.kind),
        dsl_version: value
            .dsl_version
            .as_ref()
            .map(|value| StandardScalars.positive_int(value.0).map_err(invalid))
            .transpose()?,
        schema: schema(&value.schema)?,
        normalizer: component(&value.normalizer)?,
        defaults: artifact(&value.defaults)?,
    })
}
pub fn reader(value: &d::ReaderProfile) -> Result<c::ReaderProfile> {
    Ok(c::ReaderProfile {
        project_config: c::ProjectConfigProfile {
            schema: schema(&value.project_config.schema)?,
            normalizer: component(&value.project_config.normalizer)?,
            defaults: artifact(&value.project_config.defaults)?,
        },
        documents: value
            .documents
            .iter()
            .map(document_profile)
            .collect::<Result<_>>()?,
    })
}
fn selector(value: &d::ObjectSelector) -> Result<c::ObjectSelector> {
    Ok(c::ObjectSelector {
        r#type: name(&value.r#type)?,
        version: StandardScalars
            .positive_int(value.version.0)
            .map_err(invalid)?,
        schema: schema(&value.schema)?,
        value: artifact(&value.value)?,
    })
}
fn effect(value: &d::EffectScope) -> Result<c::EffectScope> {
    Ok(c::EffectScope {
        resource: name(&value.resource)?,
        access: match value.access {
            d::Access::Read => c::ResourceAccess::Read,
            d::Access::Write => c::ResourceAccess::Write,
        },
        selection: match &value.selection {
            d::EffectSelection::Precise { selector: value } => c::EffectSelection::Precise {
                selector: selector(value)?,
            },
            d::EffectSelection::Opaque {
                reason,
                upper_bound,
            } => c::EffectSelection::Opaque {
                reason: reason.clone(),
                upper_bound: selector(upper_bound)?,
            },
        },
    })
}
pub fn writer(value: &d::WriterBinding) -> Result<c::WriterBinding> {
    Ok(c::WriterBinding {
        id: identity(&value.id)?,
        kind: match value.kind {
            d::WriterKind::BuiltinStatic => c::WriterKind::BuiltinStatic,
            d::WriterKind::External => c::WriterKind::External,
        },
        component: component(&value.component)?,
        input_schema: schema(&value.input_schema)?,
        output_schema: schema(&value.output_schema)?,
        allowed_effects: value
            .allowed_effects
            .iter()
            .map(effect)
            .collect::<Result<_>>()?,
    })
}

pub fn trusted_program(value: &w::execution::TrustedProgram) -> Result<c::TrustedProgram> {
    Ok(c::TrustedProgram {
        executable: artifact(&value.executable)?,
        runtime: artifact(&value.runtime)?,
        arguments: value.arguments.clone(),
        cwd_snapshot: artifact(&value.cwd_snapshot)?,
        environment_names: value
            .environment_names
            .iter()
            .map(|name| name.0.clone())
            .collect(),
        public_environment: value
            .public_environment
            .iter()
            .map(|(name, value)| (name.0.clone(), value.0.clone()))
            .collect(),
        policy: artifact(&value.policy)?,
    })
}

pub fn writer_attempt(value: &d::WriterAttemptRef) -> Result<c::WriterAttemptRef> {
    Ok(c::WriterAttemptRef {
        attempt_id: identity(&value.attempt_id)?,
        request_id: identity(&value.request_id)?,
        snapshot: digest(&value.snapshot, "migra/compilation/1/jcs-rfc8785-v1")?,
        writer: writer(&value.writer)?,
        output: artifact(&value.output)?,
        evidence: value.evidence.iter().map(artifact).collect::<Result<_>>()?,
    })
}

pub fn writer_lowering(
    value: &d::LoweredOperations,
    budget: &mut ValueBudget,
) -> Result<c::LoweredOperations> {
    let recipe = recipe(&value.recipe, budget)?;
    let mut assets = Vec::new();
    for asset in &value.assets {
        budget.node(0)?;
        budget.text(&asset.path.0)?;
        budget.text(&asset.media_type)?;
        assets.push(c::AssetEntry {
            path: StandardScalars
                .virtual_path(asset.path.0.clone())
                .map_err(invalid)?,
            media_type: asset.media_type.clone(),
            blob: blob(&asset.blob)?,
            sensitivity: match asset.sensitivity {
                d::Sensitivity::Public => c::Sensitivity::Public,
                d::Sensitivity::Protected => c::Sensitivity::Protected,
            },
        });
    }
    let mut entries = Vec::new();
    for entry in &value.source_map {
        budget.node(0)?;
        budget.text(&entry.source_path.0)?;
        entries.push(c::ProvenanceEntry {
            output_pointer: pointer(&entry.output_pointer)?,
            source_path: StandardScalars
                .virtual_path(entry.source_path.0.clone())
                .map_err(invalid)?,
            source_pointer: entry.source_pointer.as_ref().map(pointer).transpose()?,
            byte_range: entry
                .byte_range
                .as_ref()
                .map(|range| -> Result<c::ByteRange> {
                    Ok(c::ByteRange {
                        start: unsigned(&range.start)?,
                        end: unsigned(&range.end)?,
                    })
                })
                .transpose()?,
        });
    }
    let determinism = match &value.determinism {
        d::Determinism::Deterministic { inputs } => c::Determinism::Deterministic {
            inputs: inputs.iter().map(artifact).collect::<Result<_>>()?,
        },
        d::Determinism::BoundedNondeterminism {
            observations,
            boundaries,
        } => c::Determinism::BoundedNondeterminism {
            observations: observations.iter().map(artifact).collect::<Result<_>>()?,
            boundaries: boundaries.iter().map(name).collect::<Result<_>>()?,
        },
    };
    let mut generated_blobs = Vec::new();
    for generated in &value.generated_blobs {
        budget.node(0)?;
        let reference = blob(&generated.r#ref)?;
        let bytes = recipe::bytes(&generated.bytes, budget)?;
        if reference.byte_length != bytes.len() as u64 {
            return Err(invalid(()));
        }
        generated_blobs.push(c::BlobBytes { reference, bytes });
    }
    Ok(c::LoweredOperations {
        recipe,
        assets,
        source_map: entries,
        determinism,
        generated_blobs,
    })
}
fn operation_registration(value: &d::OperationRegistration) -> Result<c::OperationRegistration> {
    Ok(c::OperationRegistration {
        r#type: name(&value.r#type)?,
        version: StandardScalars
            .positive_int(value.version.0)
            .map_err(invalid)?,
        schema: schema(&value.schema)?,
        payload_schema: schema(&value.payload_schema)?,
        profiles: unique(value.profiles.iter().map(identity))?,
        required_capabilities: unique(value.required_capabilities.iter().map(name))?,
    })
}
/// Reader/defaults come from the explicitly materialized normalizer. They cannot
/// be inferred from a config version or silently substituted during lock decode.
/// CLI pins remain in original bytes even though core does not own their shape.
pub fn lock(
    value: &w::commands::LockDocument,
    reference: &w::ArtifactRef,
    bytes: &[u8],
    observed_revision: &w::Revision,
    selected_reader: &c::ReaderProfile,
) -> Result<c::LockSnapshot> {
    if bytes.len() > 16_777_216 {
        return Err(exhausted());
    }
    if reference.kind != "migra.lock" || reference.format_revision != 1 || value.lock_version != 1 {
        return Err(CodecErrorCode::UnsupportedContract.into());
    }
    let parsed = w::codec::parse_json(
        bytes,
        &w::commands::CodecLimits {
            max_bytes: w::UInt64Decimal("16777216".into()),
            max_depth: 64,
            max_items: w::UInt64Decimal("65536".into()),
        },
    )
    .map_err(CodecFailure::from)?;
    let decoded: w::commands::LockDocument =
        serde_json::from_value(parsed.clone()).map_err(invalid)?;
    if &decoded != value {
        return Err(invalid(()));
    }
    let canonical = w::codec::canonical_json("migra/lock/1/jcs-rfc8785-v1", &parsed)
        .map_err(CodecFailure::from)?;
    if canonical.bytes != bytes {
        return Err(CodecErrorCode::NoncanonicalValue.into());
    }
    if canonical.digest != reference.digest
        || unsigned(&reference.byte_length)? != bytes.len() as u64
    {
        return Err(invalid(()));
    }
    let reader = semantic_json::reader_profile(selected_reader).map_err(invalid)?;
    if value.project_config.schema_ref != reader.project_config.schema
        || value.project_config.normalizer_ref != reader.project_config.normalizer
        || value.document_profiles != reader.documents
    {
        return Err(CodecErrorCode::UnsupportedContract.into());
    }
    let lock = c::LockSnapshot {
        artifact: artifact(reference)?,
        bytes: bytes.to_vec(),
        revision: revision(observed_revision)?,
        project_id: identity(&value.project_id)?,
        project_config: selected_reader.project_config.clone(),
        document_profiles: value
            .document_profiles
            .iter()
            .map(document_profile)
            .collect::<Result<_>>()?,
        compiler: component(&value.compiler)?,
        writers: value.writers.iter().map(writer).collect::<Result<_>>()?,
        profiles: value
            .profiles
            .iter()
            .map(runtime_profile)
            .collect::<Result<_>>()?,
        schemas: schema_closure(&value.schemas)?,
        operations: value
            .operations
            .iter()
            .map(operation_registration)
            .collect::<Result<_>>()?,
    };
    if semantic_json::lock(&lock).map_err(invalid)? != *value {
        return Err(CodecErrorCode::NoncanonicalValue.into());
    }
    Ok(lock)
}

/// Counts semantic expression/value nodes and binding/step entries. UTF-8
/// accounting includes literal keys and symbolic name/pointer values.
pub struct ValueBudget {
    pub nodes: usize,
    pub max_depth: usize,
    pub string_bytes: usize,
}
impl ValueBudget {
    pub fn node(&mut self, depth: usize) -> Result<()> {
        if self.nodes == 0 || depth > self.max_depth || depth > 64 {
            return Err(exhausted());
        }
        self.nodes -= 1;
        Ok(())
    }
    pub fn text(&mut self, value: &str) -> Result<()> {
        self.string_bytes = self
            .string_bytes
            .checked_sub(value.len())
            .ok_or_else(exhausted)?;
        Ok(())
    }
}
pub fn public_value(value: &d::PublicValue, budget: &mut ValueBudget) -> Result<c::PublicValue> {
    public_at(value, budget, 0)
}
fn public_at(
    value: &d::PublicValue,
    budget: &mut ValueBudget,
    depth: usize,
) -> Result<c::PublicValue> {
    budget.node(depth)?;
    Ok(match value {
        d::PublicValue::Boolean(value) => c::PublicValue::Boolean(*value),
        d::PublicValue::Integer(value) => {
            c::PublicValue::Integer(StandardScalars.safe_int(value.0).map_err(invalid)?)
        }
        d::PublicValue::String(value) => {
            budget.text(value)?;
            c::PublicValue::String(value.clone())
        }
        d::PublicValue::List(values) => c::PublicValue::List(
            values
                .iter()
                .map(|value| public_at(value, budget, depth + 1))
                .collect::<Result<_>>()?,
        ),
        d::PublicValue::Map(values) => {
            let mut output = BTreeMap::new();
            for (key, value) in values {
                budget.text(key)?;
                output.insert(key.clone(), public_at(value, budget, depth + 1)?);
            }
            c::PublicValue::Object(output)
        }
    })
}

pub fn expression(value: &d::ValueExpr, budget: &mut ValueBudget) -> Result<c::ValueExpr> {
    expression_at(value, budget, 0)
}
fn expression_at(
    value: &d::ValueExpr,
    budget: &mut ValueBudget,
    depth: usize,
) -> Result<c::ValueExpr> {
    budget.node(depth)?;
    Ok(match value {
        d::ValueExpr::Literal { value } => c::ValueExpr::Literal {
            value: public_at(value, budget, depth + 1)?,
        },
        d::ValueExpr::Null {} => c::ValueExpr::Null,
        d::ValueExpr::Input {
            name: value,
            pointer: path,
        } => {
            budget.text(&value.0)?;
            if let Some(path) = path {
                budget.text(&path.0)?;
            }
            c::ValueExpr::Input {
                name: name(value)?,
                pointer: path.as_ref().map(pointer).transpose()?,
            }
        }
        d::ValueExpr::Resource { name: value } => {
            budget.text(&value.0)?;
            c::ValueExpr::Resource { name: name(value)? }
        }
        d::ValueExpr::Secret { name: value } => {
            budget.text(&value.0)?;
            c::ValueExpr::Secret { name: name(value)? }
        }
        d::ValueExpr::StepOutput {
            step,
            pointer: path,
        } => {
            let mut names = Vec::new();
            for segment in &step.0 {
                budget.node(depth + 1)?;
                budget.text(&segment.0)?;
                names.push(name(segment)?);
            }
            budget.text(&path.0)?;
            c::ValueExpr::StepOutput {
                step: StandardScalars.step_path(names).map_err(invalid)?,
                pointer: pointer(path)?,
            }
        }
    })
}
pub fn payload(
    value: &d::SchemaBoundPayload,
    budget: &mut ValueBudget,
) -> Result<c::SchemaBoundPayload> {
    budget.node(0)?;
    let mut bindings = BTreeMap::new();
    for (path, value) in &value.bindings {
        budget.node(1)?;
        budget.text(&path.0)?;
        bindings.insert(pointer(path)?, expression_at(value, budget, 2)?);
    }
    Ok(c::SchemaBoundPayload {
        schema: schema(&value.schema)?,
        template: artifact(&value.template)?,
        bindings,
    })
}
pub fn compile_input(value: &d::CompileInput, budget: &mut ValueBudget) -> Result<c::CompileInput> {
    budget.node(0)?;
    budget.text(&value.name.0)?;
    Ok(c::CompileInput {
        name: name(&value.name)?,
        r#type: type_ref(&value.r#type)?,
        value: expression_at(&value.value, budget, 1)?,
    })
}
