//! Explicit conversion into raw protocol carriers. These conversions confer no
//! schema proof or execution authority; the normal validation boundary follows.
use migra_core as c;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
mod execution_reports;
pub use execution_reports::{dispatch_report, effect_observation};

trait SemanticJson {
    fn json(&self) -> Value;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SemanticBridgeError {
    Unrepresentable,
}
/// Bare wire digests omit their domain. Never silently retag one during export.
pub fn digest(
    value: &c::Digest,
    expected_domain: &str,
) -> Result<crate::Digest, SemanticBridgeError> {
    if value.domain().as_str() != expected_domain {
        return Err(SemanticBridgeError::Unrepresentable);
    }
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn plan_intent(
    value: &c::PlanIntent,
) -> Result<crate::domain::PlanIntent, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn plan_selection(
    value: &c::PlanSelection,
) -> Result<crate::domain::PlanSelection, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn inspection_target(
    value: &c::InspectionTarget,
) -> Result<crate::execution::InspectionTarget, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn component(
    value: &c::PinnedComponent,
) -> Result<crate::domain::PinnedComponent, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn schema_ref(value: &c::SchemaRef) -> Result<crate::SchemaRef, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn reader_profile(
    value: &c::ReaderProfile,
) -> Result<crate::domain::ReaderProfile, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn schema_closure(
    value: &c::SchemaClosure,
) -> Result<crate::domain::SchemaClosure, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn artifact_ref(value: &c::ArtifactRef) -> Result<crate::ArtifactRef, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn blob_ref(value: &c::BlobRef) -> Result<crate::BlobRef, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn provenance(
    value: &c::ProvenanceEntry,
) -> Result<crate::domain::ProvenanceEntry, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn public_value(value: &c::PublicValue) -> Value {
    value.json()
}
/// Export raw operation data. Schema/evidence validation remains separate.
pub fn operation(value: &c::Operation) -> Result<crate::domain::Operation, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn bootstrap_record(
    value: &c::BootstrapRecord,
    meaning_domain: &str,
) -> Result<crate::execution::BootstrapRecord, SemanticBridgeError> {
    digest(&value.binding.meaning_digest, meaning_domain)?;
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn admission_record(
    value: &c::AdmissionRecord,
    meaning_domain: &str,
) -> Result<crate::execution::AdmissionRecord, SemanticBridgeError> {
    digest(&value.binding.meaning_digest, meaning_domain)?;
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn effect_ticket(
    value: &c::EffectTicket,
    meaning_domain: &str,
    unit_domain: &str,
) -> Result<crate::execution::EffectTicket, SemanticBridgeError> {
    digest(&value.admission.binding.meaning_digest, meaning_domain)?;
    digest(&value.unit_digest, unit_domain)?;
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn resolved_value(
    value: &c::ResolvedValue,
) -> Result<crate::domain::ResolvedValue, SemanticBridgeError> {
    let value = match value {
        c::ResolvedValue::Public { r#type, value } => tagged(
            "public",
            record([("type", r#type.json()), ("value", value.json())]),
        ),
        c::ResolvedValue::Null { r#type } => tagged("null", record([("type", r#type.json())])),
        c::ResolvedValue::Protected { r#type, reference } => tagged(
            "protected",
            record([("type", r#type.json()), ("reference", reference.json())]),
        ),
        c::ResolvedValue::Resource { reference } => {
            tagged("resource", record([("reference", reference.json())]))
        }
    };
    serde_json::from_value(value).map_err(|_| SemanticBridgeError::Unrepresentable)
}
/// Preserve the actual locked CLI pin while checking every represented core
/// field. Defaults bound inside normalizer manifests are checked by the fixed
/// backend; this carrier conversion cannot select an implementation.
pub fn lock(value: &c::LockSnapshot) -> Result<crate::commands::LockDocument, SemanticBridgeError> {
    let raw = crate::codec::parse_json(
        &value.bytes,
        &crate::commands::CodecLimits {
            max_bytes: crate::UInt64Decimal("16777216".into()),
            max_depth: 64,
            max_items: crate::UInt64Decimal("65536".into()),
        },
    )
    .map_err(|_| SemanticBridgeError::Unrepresentable)?;
    let mut projected = record([
        ("kind", Value::String("migra.lock".into())),
        ("lock_version", Value::from(1)),
        ("project_id", value.project_id.json()),
        (
            "project_config",
            record([
                ("schema_ref", value.project_config.schema.json()),
                ("normalizer_ref", value.project_config.normalizer.json()),
            ]),
        ),
        ("document_profiles", value.document_profiles.json()),
        ("compiler", value.compiler.json()),
        ("writers", value.writers.json()),
        ("profiles", value.profiles.json()),
        ("schemas", value.schemas.json()),
        ("operations", value.operations.json()),
    ]);
    if let Some(cli) = raw.get("cli") {
        projected["cli"] = cli.clone();
    }
    if projected != raw {
        return Err(SemanticBridgeError::Unrepresentable);
    }
    serde_json::from_value(projected).map_err(|_| SemanticBridgeError::Unrepresentable)
}
fn condition(
    value: &c::Condition,
    diagnostics: &impl Fn(&c::Diagnostics) -> Result<crate::domain::Diagnostics, SemanticBridgeError>,
) -> Result<Value, SemanticBridgeError> {
    Ok(match value {
        c::Condition::Satisfied { evidence } => {
            tagged("satisfied", record([("evidence", evidence.json())]))
        }
        c::Condition::Unsatisfied { evidence } => {
            tagged("unsatisfied", record([("evidence", evidence.json())]))
        }
        c::Condition::NotChecked { reason } => {
            tagged("not_checked", record([("reason", reason.json())]))
        }
        c::Condition::Unknown {
            diagnostics: original,
            evidence,
        } => {
            let exported = diagnostics(original)?;
            if exported.len() != original.len() {
                return Err(SemanticBridgeError::Unrepresentable);
            }
            tagged(
                "unknown",
                record([
                    ("evidence", evidence.json()),
                    (
                        "diagnostics",
                        serde_json::to_value(exported)
                            .map_err(|_| SemanticBridgeError::Unrepresentable)?,
                    ),
                ]),
            )
        }
    })
}
/// Unknown-condition diagnostics require the invocation's exact issued wire
/// records. No context-free generic core diagnostic reconstruction is offered.
pub fn bound_plan(
    value: &c::BoundPlanCore,
    diagnostics: &impl Fn(&c::Diagnostics) -> Result<crate::domain::Diagnostics, SemanticBridgeError>,
) -> Result<crate::domain::BoundPlanCore, SemanticBridgeError> {
    let conditions = value
        .conditions
        .iter()
        .map(|v| {
            Ok(record([
                ("id", v.id.json()),
                ("condition", condition(&v.condition, diagnostics)?),
            ]))
        })
        .collect::<Result<Vec<_>, SemanticBridgeError>>()?;
    serde_json::from_value(record([
        ("plan", value.plan.json()),
        ("candidate", value.candidate.json()),
        ("intent", value.intent.json()),
        ("bindings", value.bindings.json()),
        ("plan_inputs", value.plan_inputs.json()),
        ("semantic_secrets", value.semantic_secrets.json()),
        ("conditions", Value::Array(conditions)),
        ("guard_contracts", value.guard_contracts.json()),
        ("policy", value.policy.json()),
        ("execution", value.execution.json()),
        ("obligations", value.obligations.json()),
        ("recovery_link", value.recovery_link.json()),
        ("retention", value.retention.json()),
    ]))
    .map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn plan_manifest(
    value: &c::BoundPlanManifest,
    diagnostics: &impl Fn(&c::Diagnostics) -> Result<crate::domain::Diagnostics, SemanticBridgeError>,
) -> Result<crate::domain::BoundPlanManifest, SemanticBridgeError> {
    let observations = value
        .observations
        .iter()
        .map(|v| {
            Ok(record([
                ("id", v.id.json()),
                ("condition", condition(&v.condition, diagnostics)?),
                (
                    "recheck",
                    Value::String(
                        match v.recheck {
                            c::RecheckPolicy::GuardRequired => "guard_required",
                            c::RecheckPolicy::DispatchRequired => "dispatch_required",
                            c::RecheckPolicy::Informational => "informational",
                        }
                        .into(),
                    ),
                ),
            ]))
        })
        .collect::<Result<Vec<_>, SemanticBridgeError>>()?;
    serde_json::from_value(record([
        ("kind", Value::String("migra.plan".into())),
        ("plan_version", value.plan_version.json()),
        ("candidate", value.candidate.json()),
        ("project_id", value.project_id.json()),
        ("intent", value.intent.json()),
        ("bindings", value.bindings.json()),
        ("plan_inputs", value.plan_inputs.json()),
        ("semantic_secrets", value.semantic_secrets.json()),
        ("observations", Value::Array(observations)),
        ("guard_contracts", value.guard_contracts.json()),
        ("policy", value.policy.json()),
        ("execution", value.execution.json()),
        ("obligations", value.obligations.json()),
        ("recovery_link", value.recovery_link.json()),
        ("retention", value.retention.json()),
    ]))
    .map_err(|_| SemanticBridgeError::Unrepresentable)
}

pub fn recipe(value: &c::RecipeIr) -> Result<crate::domain::RecipeIr, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn candidate_manifest(
    value: &c::CandidateManifest,
) -> Result<crate::domain::CandidateManifest, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}

pub fn squash_package(
    value: &c::SquashManifest,
) -> Result<crate::domain::SquashManifest, SemanticBridgeError> {
    if value.entries.iter().any(|entry| {
        !matches!(
            entry.route,
            c::SquashRoute::OriginalContinue { .. } | c::SquashRoute::Bootstrap { .. }
        )
    }) {
        return Err(SemanticBridgeError::Unrepresentable);
    }
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn source(
    value: &c::SourceSnapshot,
) -> Result<crate::domain::SourceSnapshot, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
pub fn source_closure(
    value: &c::SourceSnapshot,
) -> Result<crate::domain::SourceClosureProjection, SemanticBridgeError> {
    let mut source = source(value)?;
    source
        .files
        .sort_by(|left, right| left.path.0.cmp(&right.path.0));
    Ok(crate::domain::SourceClosureProjection {
        files: source.files,
        entry: source.entry,
    })
}
pub fn compilation(
    value: &c::CompilationSnapshot,
) -> Result<crate::domain::CompilationProjection, SemanticBridgeError> {
    let mut source = source(&value.source)?;
    source
        .files
        .sort_by(|left, right| left.path.0.cmp(&right.path.0));
    let mut inputs = value
        .build_inputs
        .iter()
        .map(|input| {
            serde_json::from_value::<crate::domain::CompileInput>(input.json())
                .map_err(|_| SemanticBridgeError::Unrepresentable)
        })
        .collect::<Result<Vec<_>, _>>()?;
    inputs.sort_by(|left, right| left.name.0.cmp(&right.name.0));
    Ok(crate::domain::CompilationProjection {
        source,
        lock: artifact_ref(&value.lock.artifact)?,
        project_id: crate::OpaqueId(value.project_id.as_str().into()),
        graph_id: crate::OpaqueId(value.graph_id.as_str().into()),
        build_inputs: inputs,
        base_candidate: value
            .base_candidate
            .as_ref()
            .map(artifact_ref)
            .transpose()?,
    })
}
/// Carry the complete frozen input for an explicitly authorized writer.
pub fn lowering_snapshot(
    snapshot: &c::CompilationSnapshot,
    writer: crate::domain::WriterBinding,
    input_ir: &c::RecipeIr,
) -> Result<crate::domain::LoweringSnapshot, SemanticBridgeError> {
    let projected = compilation(snapshot)?;
    let fixed = lock(&snapshot.lock)?;
    Ok(crate::domain::LoweringSnapshot {
        snapshot: crate::domain::CompilationSnapshot {
            source: projected.source,
            lock: crate::domain::LockSnapshot {
                artifact: projected.lock,
                bytes: crate::domain::Base64Bytes(crate::registry::base64(&snapshot.lock.bytes)),
                revision: crate::Revision(snapshot.lock.revision.as_str().into()),
                project_id: fixed.project_id,
                project_config: crate::domain::ProjectConfigProfile {
                    schema: fixed.project_config.schema_ref,
                    normalizer: fixed.project_config.normalizer_ref,
                    defaults: artifact_ref(&snapshot.lock.project_config.defaults)?,
                },
                document_profiles: fixed.document_profiles,
                compiler: fixed.compiler,
                writers: fixed.writers,
                profiles: fixed.profiles,
                schemas: fixed.schemas,
                operations: fixed.operations,
            },
            project_id: projected.project_id,
            graph_id: projected.graph_id,
            build_inputs: projected.build_inputs,
            snapshot_digest: digest(
                &snapshot.snapshot_digest,
                "migra/compilation/1/jcs-rfc8785-v1",
            )?,
            base_candidate: projected.base_candidate,
        },
        writer,
        input_ir: recipe(input_ir)?,
        facts: None,
    })
}

pub fn metadata_input(
    value: &c::MetadataCandidateInput,
) -> Result<crate::domain::MetadataCandidateInput, SemanticBridgeError> {
    serde_json::from_value(value.json()).map_err(|_| SemanticBridgeError::Unrepresentable)
}
trait Key {
    fn key(&self) -> String;
}
impl Key for String {
    fn key(&self) -> String {
        self.clone()
    }
}
impl Key for c::Name {
    fn key(&self) -> String {
        self.as_str().into()
    }
}
impl Key for c::JsonPointer {
    fn key(&self) -> String {
        self.as_str().into()
    }
}
impl SemanticJson for String {
    fn json(&self) -> Value {
        Value::String(self.clone())
    }
}
impl SemanticJson for bool {
    fn json(&self) -> Value {
        Value::Bool(*self)
    }
}
impl SemanticJson for u64 {
    fn json(&self) -> Value {
        Value::String(self.to_string())
    }
}
impl<T: SemanticJson> SemanticJson for Vec<T> {
    fn json(&self) -> Value {
        Value::Array(self.iter().map(SemanticJson::json).collect())
    }
}
impl<T: SemanticJson + Ord> SemanticJson for BTreeSet<T> {
    fn json(&self) -> Value {
        Value::Array(self.iter().map(SemanticJson::json).collect())
    }
}
impl<K: Key + Ord, V: SemanticJson> SemanticJson for BTreeMap<K, V> {
    fn json(&self) -> Value {
        Value::Object(
            self.iter()
                .map(|(key, value)| (key.key(), value.json()))
                .collect(),
        )
    }
}
impl<T: SemanticJson> SemanticJson for Box<T> {
    fn json(&self) -> Value {
        self.as_ref().json()
    }
}
impl<T: SemanticJson> SemanticJson for Option<T> {
    fn json(&self) -> Value {
        self.as_ref().map_or(Value::Null, SemanticJson::json)
    }
}
impl<Tag> SemanticJson for c::Id<Tag> {
    fn json(&self) -> Value {
        Value::String(self.as_str().into())
    }
}
macro_rules! strings { ($($ty:ty),+)=> { $(impl SemanticJson for $ty { fn json(&self)->Value { Value::String(self.as_str().into()) } })+ }; }
strings!(
    c::Name,
    c::Revision,
    c::Timestamp,
    c::VirtualPath,
    c::JsonPointer
);
impl SemanticJson for c::PositiveInt {
    fn json(&self) -> Value {
        Value::Number(self.get().into())
    }
}
impl SemanticJson for c::SafeInt {
    fn json(&self) -> Value {
        Value::Number(self.get().into())
    }
}
impl SemanticJson for c::StepPath {
    fn json(&self) -> Value {
        Value::Array(self.segments().iter().map(SemanticJson::json).collect())
    }
}
impl SemanticJson for c::DurationMs {
    fn json(&self) -> Value {
        self.0.json()
    }
}
impl SemanticJson for c::Digest {
    fn json(&self) -> Value {
        use std::fmt::Write;
        let mut text = String::from("sha256:");
        for byte in self.bytes() {
            write!(&mut text, "{byte:02x}").unwrap();
        }
        Value::String(text)
    }
}

fn record(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(key, value)| (key.trim_start_matches("r#").into(), value))
            .collect(),
    )
}
fn tagged(kind: &str, value: Value) -> Value {
    let Value::Object(mut fields) = value else {
        unreachable!("record projection")
    };
    fields.insert("kind".into(), Value::String(kind.into()));
    Value::Object(fields)
}
macro_rules! records { ($($ty:ident { $($field:ident),* $(,)? })+) => {
    $(impl SemanticJson for c::$ty { fn json(&self)->Value { record([$( (stringify!($field),self.$field.json()) ),*]) } })+
}; }
macro_rules! labels { ($ty:ident { $($variant:ident=>$label:literal),+ $(,)? }) => {
    impl SemanticJson for c::$ty { fn json(&self)->Value { Value::String(match self { $(Self::$variant=>$label),+ }.into()) } }
}; }
macro_rules! tagged_records { ($($ty:ident=>$label:literal { $($field:ident),* $(,)? })+) => {
    $(impl SemanticJson for c::$ty { fn json(&self)->Value { tagged($label,record([$( (stringify!($field),self.$field.json()) ),*])) } })+
}; }
macro_rules! tagged_enum { ($ty:ident { $($variant:ident=>$label:literal { $($field:ident),* $(,)? }),+ $(,)? }) => {
    impl SemanticJson for c::$ty { fn json(&self)->Value { match self { $(Self::$variant { $($field),* }=>tagged($label,record([$( (stringify!($field),$field.json()) ),*]))),+ } } }
}; }
macro_rules! wrapped { ($ty:ident { $($variant:ident),+ }) => {
    impl SemanticJson for c::$ty { fn json(&self)->Value { match self { $(Self::$variant(value)=>value.json()),+ } } }
}; }

records! {
    ArtifactRef { kind,format_revision,digest,byte_length }
    BlobRef { digest,byte_length }
    SchemaRef { id,revision,digest }
    TypeRef { schema,pointer }
    ArtifactEntry { name,artifact }
    ResourceBudget { limits }
    SchemaBoundPayload { schema,template,bindings }
    RuntimeProfileRef { adapter_id,descriptor,profile_id,runtime_manifest }
    TargetBinding { binding,binding_revision,identity,resource_name,profile }
    InspectionTarget { registered_target_id,binding,binding_revision,profile,expected_identity,requested_scope }
    ExecutionBinding { target,candidate,plan,request_id,meaning_digest }
    AttemptRef { run_id,activation_id,effect_id,attempt_id,session_generation }
    BootstrapContext { project_id,scope_id,graph_id }
    BootstrapBinding { target,observed_physical_target_id,intended_incarnation,context,candidate,plan,request_id,meaning_digest }
    BootstrapRecord { binding,physical_target_id,target_incarnation,run_id,creation_receipt,authority_revision,created_at }
    AdmissionRecord { binding,run_id,activation_id,admission_revision,receipt,accepted_at }
    EffectTicket { admission,target,attempt,qualified_step,unit_digest,expected_effect_revision,authority_proof }
    ObservationStamp { observed_at,evidence }
    Coverage { requested,checked,excluded,unsupported }
    RecoveryKey { target,request_id,meaning_digest,plan,attempt,reservation }
    ReservationRecovery { request_id,meaning_digest }
    InputDecl { name,r#type,phase,required,default }
    ResourceDecl { name,kind,adapter }
    SecretDecl { name,r#type,purpose }
    OutputContract { r#type,sensitivity,required_for_completion }
    ObjectSelector { r#type,version,schema,value }
    EffectScope { resource,access,selection }
    ObjectCoverage { selection,mode,required_facets }
    Evidence { artifact,observed_at,coverage,profile }
    Operation { r#type,version,schema,resource,payload,effects,transaction,completion,recovery,output,required_capabilities }
    StepHeader { id,needs }
    AtomicOutput { source,contract }
    BatchIdentity { stable_key,key_type,source_version,source_set_policy }
    BatchCheckpoint { codec,effect_atomicity,recovery }
    BatchTermination { predicate,required_coverage }
    BatchBudget { batch_size,concurrency,execution }
    Obligation { id,revision,completion,step,coverage,required_evidence_schema }
    ReverseRecipe { kind,recipe,prerequisites,retained_assets }
    RecipeIr { kind,ir_version,context,change_id,resources,inputs,secrets,steps,obligations,reverse }
    SourceSnapshot { files,entry,source_digest,source_revision }
    PinnedComponent { id,version,manifest,assets }
    ProjectConfigProfile { schema,normalizer,defaults }
    ReaderProfile { project_config,documents }
    ByteRange { start,end }
    ProvenanceEntry { output_pointer,source_path,source_pointer,byte_range }
    DocumentProfile { kind,dsl_version,schema,normalizer,defaults }
    SchemaClosure { roots,documents,supported_vocabularies }
    OperationRegistration { r#type,version,schema,payload_schema,profiles,required_capabilities }
    WriterBinding { id,kind,component,input_schema,output_schema,allowed_effects }
    WriterAttemptRef { attempt_id,request_id,snapshot,writer,output,evidence }
    CompileInput { name,r#type,value }
    AssetEntry { path,media_type,blob,sensitivity }
    CandidateManifest { kind,candidate_version,context,ir,source,source_digest,lock,compiler,writer_attempt,base_candidate,schemas,assets,provenance }
    HistoryKey { physical_target_id,target_incarnation,project_id,scope_id,graph_id }
    GraphRevision { graph_id,graph_revision }
    PlanBinding { resource,identity,binding_ref,binding_revision,selector,profile }
    SemanticSecretBinding { name,provider,version,protected_ref,r#type }
    RecoveryLink { run_id,expected_revision }
    ResourceRevision { resource,revision }
    MetadataCandidateInput { project_id,intent,selection,expected_revisions,builtin_recipe,profiles,fixed_records }
    ScalarTargetSelection { registered_target_id,scope_id,graph_id,environment,binding_id }
    ResourcePlanSelection { resource,binding_ref,binding_revision,profile,environment }
    OperationRef { candidate,step }
    ObligationRef { id,revision }
    SquashGraphNode { id,artifact,state }
    SquashGraphEdge { id,from,to,recipe }
    SquashGraphRange { nodes,edges,entries,exits,retained_internal_goals,external_dependencies }
    LeafLineage { leaf,through }
    RewriteRule { id,version,manifest }
    RewriteApplication { rule,input,output,preconditions,allowed_entries,preserved_contract,evidence }
    SquashObligationMapping { source,replacement,mode,predicate,evidence }
    SquashEntryCondition { structure,required_obligations,required_receipts,predicates,active_or_unknown_effects,empty_target }
    SquashEntry { id,condition,route,obligations,required_inputs,profile }
    PreservedBoundary { kind,before,after,contract }
    PreservedSegment { original,reason,boundaries }
    SquashReverseCheckpoint { entry_id,state,recipe,required_originals,required_data,eligibility,evidence }
}
labels!(ObligationMappingMode { OriginalReceipt=>"original_receipt",CurrentPredicate=>"current_predicate",
    BootstrapEvidence=>"bootstrap_evidence",NotApplicableEmpty=>"not_applicable_empty",PreserveOriginal=>"preserve_original" });
labels!(ActiveEffectPolicy { RequireReconciliation=>"require_reconciliation" });
labels!(SquashDisposition { Preserve=>"preserve", Replace=>"replace", Omit=>"omit" });
labels!(PreservedBoundaryKind { TransactionCommit=>"transaction_commit",Lock=>"lock",Authorization=>"authorization",
    Checkpoint=>"checkpoint",Verification=>"verification",Cutover=>"cutover",ExternalDependency=>"external_dependency" });

impl SemanticJson for c::SquashManifest {
    fn json(&self) -> Value {
        record([
            ("kind", "migra.squash".to_owned().json()),
            ("format_version", self.format_version.json()),
            ("squash_id", self.squash_id.json()),
            ("source_graph", self.source_graph.json()),
            (
                "source_catalog_revision",
                self.source_catalog_revision.json(),
            ),
            ("source_artifacts", self.source_artifacts.json()),
            ("parent_squashes", self.parent_squashes.json()),
            ("leaf_lineage", self.leaf_lineage.json()),
            ("range", self.range.json()),
            ("operations", self.operations.json()),
            ("entries", self.entries.json()),
            ("rewrites", self.rewrites.json()),
            ("preserved_segments", self.preserved_segments.json()),
            ("reverse_checkpoints", self.reverse_checkpoints.json()),
            ("support_policy", self.support_policy.json()),
            ("compiler", self.compiler.json()),
            ("profiles", self.profiles.json()),
            ("schemas", self.schemas.json()),
            ("retained_assets", self.retained_assets.json()),
            ("provenance", self.provenance.json()),
        ])
    }
}
impl SemanticJson for c::SquashOperationMapping {
    fn json(&self) -> Value {
        record([
            ("disposition", self.disposition.json()),
            ("source", self.source.json()),
            ("replacement", self.replacement.json()),
            ("rule", self.rule.json()),
            ("evidence", self.evidence.json()),
        ])
    }
}
impl SemanticJson for c::SquashRoute {
    fn json(&self) -> Value {
        match self {
            c::SquashRoute::OriginalContinue { recipes } => {
                tagged("original_continue", record([("recipes", recipes.json())]))
            }
            c::SquashRoute::Bootstrap { candidate } => {
                tagged("bootstrap", record([("candidate", candidate.json())]))
            }
            _ => Value::Null,
        }
    }
}
tagged_records! {
    InvokeStep=>"invoke" { header,operation }
    AssertStep=>"assert" { header,probe,expect,coverage,on_unknown }
    AtomicStep=>"atomic" { header,resource,bindings,steps,outputs }
    BatchStep=>"batch" { header,bindings,item_input,iterator,identity,body,checkpoint,termination,budget,output }
}
wrapped!(Step {
    Invoke,
    Assert,
    Atomic,
    Batch
});
wrapped!(AtomicChild { Invoke, Assert });
wrapped!(BatchChild {
    Invoke,
    Assert,
    Atomic
});
labels!(InputPhase { Build=>"build",Plan=>"plan" });
labels!(SecretPurpose { SemanticPayload=>"semantic_payload",Credential=>"credential" });
labels!(Sensitivity { Public=>"public",Protected=>"protected" });
labels!(ResourceAccess { Read=>"read",Write=>"write" });
labels!(CoverageMode { WholeObject=>"whole_object",DeclaredSubset=>"declared_subset" });
labels!(TransactionRequirement { Required=>"required",Forbidden=>"forbidden",ExecutorDefined=>"executor_defined" });
labels!(CompletionRequirement { EffectReceipt=>"effect_receipt",StateSatisfaction=>"state_satisfaction" });
labels!(UnknownConditionPolicy { Block=>"block" });
labels!(CheckpointAtomicity { SameCommit=>"same_commit",RecoverableSeparate=>"recoverable_separate" });
labels!(ReverseKind { StructuralReverse=>"structural_reverse",Compensation=>"compensation",Restore=>"restore" });
labels!(RecipeKind { MigraIr=>"migra.ir" });
labels!(CandidateKind { MigraCandidate=>"migra.candidate" });
labels!(SourceRole { Document=>"document",Native=>"native",Dataset=>"dataset" });
labels!(DocumentKind { Project=>"project",Fragment=>"fragment",Change=>"change",TestSuite=>"test_suite",Values=>"values",Targets=>"targets" });
labels!(WriterKind { BuiltinStatic=>"builtin_static",External=>"external" });
tagged_enum!(EffectSelection { Precise=>"precise" { selector },Opaque=>"opaque" { reason,upper_bound } });
tagged_enum!(Expectation { Boolean=>"boolean" { value },Typed=>"typed" { r#type,predicate } });
tagged_enum!(CandidateContext { Graph=>"graph" { project_id,graph_id },Metadata=>"metadata" { project_id,selection,intent } });
tagged_enum!(BindingIdentity {
    DatabaseGraph=>"database_graph" { history,scope_revision,graph_revision },
    DatabaseScope=>"database_scope" { physical_target_id,incarnation,project_id,scope_id,scope_revision,graphs },
    Storage=>"storage" { authority,namespace,revision },Resource=>"resource" { identity_schema,identity,authority,revision }
});
labels!(AuthorityPresence { Present=>"present",Absent=>"absent",Unknown=>"unknown" });
tagged_enum!(GuardState { Held=>"held" { session_generation,evidence },Lost=>"lost" { evidence },Unknown=>"unknown" { evidence } });
tagged_enum!(ObservedTargetIdentity {
    Database=>"database" { physical_target_id,target_incarnation,authority_presence },
    Storage=>"storage" { authority,namespace,revision },
    Resource=>"resource" { identity_schema,identity,authority,revision }
});
impl SemanticJson for c::ExpectedRevision {
    fn json(&self) -> Value {
        match self {
            Self::Absent => tagged("absent", record([])),
            Self::Exact { revision } => tagged("exact", record([("revision", revision.json())])),
        }
    }
}
tagged_enum!(ArtifactSelector { Exact=>"exact" { artifact },Registered=>"registered" { id,expected_revision } });
tagged_enum!(GoalSelection { Artifact=>"artifact" { selector },BindingGoal=>"binding_goal" { binding_id } });
tagged_enum!(PlanSelection { Single=>"single" { target },Resources=>"resources" { bindings },ExplicitSet=>"explicit_set" { targets_document },Storage=>"storage" { store,expected_catalog_revision },ScopeTransition=>"scope_transition" { registered_target_id,project_id,scope_id,environment } });
tagged_enum!(PlanIntent {
    Forward=>"forward" { goal },Down=>"down" { goal },Revert=>"revert" { change_id },Recover=>"recover" { from_run },
    Adopt=>"adopt" { squash },Baseline=>"baseline" { state,management_scope,initialize_authority },Repair=>"repair" { from_run,correction_evidence },
    Scope=>"scope" { to_scope_revision },Restore=>"restore" { source,concurrent_write_policy },Prune=>"prune" { objects,retention_scope },
    ExternalFile=>"external_file" { binding,file }
});

impl SemanticJson for c::PublicValue {
    fn json(&self) -> Value {
        match self {
            Self::Boolean(v) => v.json(),
            Self::Integer(v) => v.json(),
            Self::String(v) => v.json(),
            Self::List(v) => v.json(),
            Self::Object(v) => v.json(),
        }
    }
}
impl SemanticJson for c::ValueExpr {
    fn json(&self) -> Value {
        match self {
            Self::Null => tagged("null", Value::Object(Map::new())),
            Self::Literal { value } => tagged("literal", record([("value", value.json())])),
            Self::Input { name, pointer } => tagged(
                "input",
                record([("name", name.json()), ("pointer", pointer.json())]),
            ),
            Self::Resource { name } => tagged("resource", record([("name", name.json())])),
            Self::Secret { name } => tagged("secret", record([("name", name.json())])),
            Self::StepOutput { step, pointer } => tagged(
                "step_output",
                record([("step", step.json()), ("pointer", pointer.json())]),
            ),
        }
    }
}
impl SemanticJson for c::RecoveryContract {
    fn json(&self) -> Value {
        match self {
            Self::None => tagged("none", Value::Object(Map::new())),
            Self::TransactionReceipt { receipt_schema } => tagged(
                "transaction_receipt",
                record([("receipt_schema", receipt_schema.json())]),
            ),
            Self::ProviderIdempotency {
                key_input,
                validity,
                lookup,
            } => tagged(
                "provider_idempotency",
                record([
                    ("key_input", key_input.json()),
                    ("validity", validity.json()),
                    ("lookup", lookup.json()),
                ]),
            ),
            Self::EffectProbe { probe, coverage } => tagged(
                "effect_probe",
                record([("probe", probe.json()), ("coverage", coverage.json())]),
            ),
            Self::ResumableExecutor {
                checkpoint_schema,
                protocol,
            } => tagged(
                "resumable_executor",
                record([
                    ("checkpoint_schema", checkpoint_schema.json()),
                    ("protocol", protocol.json()),
                ]),
            ),
        }
    }
}
impl SemanticJson for c::SourceFile {
    fn json(&self) -> Value {
        record([
            ("path", self.path.json()),
            ("role", self.role.json()),
            ("bytes", Value::String(crate::registry::base64(&self.bytes))),
            ("digest", self.digest.json()),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use c::ScalarSemantics;
    fn name(value: &str) -> c::Name {
        c::StandardScalars.name(value.into()).unwrap()
    }
    fn id<T>(value: &str) -> c::Id<T> {
        c::StandardScalars.identity(value.into()).unwrap()
    }

    #[test]
    fn recipe_projection_preserves_graph_and_optional_field_semantics() {
        let scalar = c::StandardScalars;
        let recipe_value = c::RecipeIr {
            kind: c::RecipeKind::MigraIr,
            ir_version: scalar.positive_int(1).unwrap(),
            context: c::CandidateContext::Graph {
                project_id: id("project"),
                graph_id: id("graph"),
            },
            change_id: id("change"),
            resources: vec![c::ResourceDecl {
                name: name("db"),
                kind: name("database"),
                adapter: None,
            }],
            inputs: vec![],
            secrets: vec![],
            steps: vec![],
            obligations: vec![],
            reverse: vec![],
        };
        let wire = serde_json::to_value(recipe(&recipe_value).unwrap()).unwrap();
        assert_eq!(wire["kind"], "migra.ir");
        assert_eq!(
            wire["context"],
            serde_json::json!({"kind":"graph","project_id":"project","graph_id":"graph"})
        );
        assert_eq!(
            wire["resources"][0],
            serde_json::json!({"name":"db","kind":"database"})
        );
        let mut oversized = recipe_value.clone();
        oversized.ir_version = scalar.positive_int(256).unwrap();
        assert_eq!(
            recipe(&oversized),
            Err(SemanticBridgeError::Unrepresentable)
        );
    }

    #[test]
    fn source_projection_preserves_raw_bytes_and_arbitrary_virtual_names() {
        let scalar = c::StandardScalars;
        let path = scalar.virtual_path("changes/지역.sql".into()).unwrap();
        let digest = scalar
            .digest(
                name("migra/blob/1/raw-sha256"),
                c::DigestAlgorithm::Sha256,
                [1; 32],
            )
            .unwrap();
        let snapshot = c::SourceSnapshot {
            files: vec![c::SourceFile {
                path: path.clone(),
                role: c::SourceRole::Native,
                bytes: vec![0, 255, 10],
                digest: digest.clone(),
            }],
            entry: path,
            source_digest: digest,
            source_revision: scalar.revision("revision".into()).unwrap(),
        };
        let value = serde_json::to_value(source(&snapshot).unwrap()).unwrap();
        assert_eq!(value["files"][0]["bytes"], "AP8K");
        assert_eq!(value["files"][0]["path"], "changes/지역.sql");
        assert_eq!(
            value["files"][0]["digest"],
            format!("sha256:{}", "01".repeat(32))
        );
        let closure = serde_json::to_value(source_closure(&snapshot).unwrap()).unwrap();
        let mut changed = snapshot.clone();
        changed.source_revision = scalar.revision("different-capture".into()).unwrap();
        changed.source_digest = scalar
            .digest(
                name("different-domain"),
                c::DigestAlgorithm::Sha256,
                [9; 32],
            )
            .unwrap();
        assert_eq!(
            serde_json::to_value(source_closure(&changed).unwrap()).unwrap(),
            closure
        );
        assert!(closure.get("source_digest").is_none());
        assert!(closure.get("source_revision").is_none());
        let mut other = changed.files[0].clone();
        other.path = scalar.virtual_path("a/native.bin".into()).unwrap();
        changed.files.push(other);
        let ordered = serde_json::to_value(source_closure(&changed).unwrap()).unwrap();
        changed.files.reverse();
        assert_eq!(
            serde_json::to_value(source_closure(&changed).unwrap()).unwrap(),
            ordered
        );
        assert_eq!(ordered["files"][0]["path"], "a/native.bin");
    }
    #[test]
    fn compilation_projection_excludes_its_digest_and_host_lock_revision() {
        let scalar = c::StandardScalars;
        let hash = scalar
            .digest(name("fixture.domain"), c::DigestAlgorithm::Sha256, [1; 32])
            .unwrap();
        let reference = c::ArtifactRef {
            kind: name("migra.lock"),
            format_revision: scalar.positive_int(1).unwrap(),
            digest: hash.clone(),
            byte_length: 0,
        };
        let component = c::PinnedComponent {
            id: name("fixture.component"),
            version: "1.0.0".into(),
            manifest: reference.clone(),
            assets: vec![],
        };
        let schema = c::SchemaRef {
            id: name("fixture.schema"),
            revision: scalar.positive_int(1).unwrap(),
            digest: hash.clone(),
        };
        let mut snapshot = c::CompilationSnapshot {
            source: c::SourceSnapshot {
                files: vec![],
                entry: scalar.virtual_path("change.toml".into()).unwrap(),
                source_digest: hash.clone(),
                source_revision: scalar.revision("source-original".into()).unwrap(),
            },
            lock: c::LockSnapshot {
                artifact: reference.clone(),
                bytes: vec![],
                revision: scalar.revision("host-local-revision".into()).unwrap(),
                project_id: id("project"),
                project_config: c::ProjectConfigProfile {
                    schema,
                    normalizer: component.clone(),
                    defaults: reference,
                },
                document_profiles: vec![],
                compiler: component,
                writers: vec![],
                profiles: vec![],
                schemas: c::SchemaClosure {
                    roots: vec![],
                    documents: vec![],
                    supported_vocabularies: BTreeSet::new(),
                },
                operations: vec![],
            },
            project_id: id("project"),
            graph_id: id("main"),
            build_inputs: vec![],
            base_candidate: None,
            snapshot_digest: hash,
        };
        // This checks the projection only; no valid lock/source proof is asserted.
        let before = serde_json::to_value(compilation(&snapshot).unwrap()).unwrap();
        snapshot.lock.revision = scalar.revision("other-host-revision".into()).unwrap();
        snapshot.snapshot_digest = scalar
            .digest(name("other.frame"), c::DigestAlgorithm::Sha256, [9; 32])
            .unwrap();
        assert_eq!(
            serde_json::to_value(compilation(&snapshot).unwrap()).unwrap(),
            before
        );
        assert!(before.get("snapshot_digest").is_none());
        assert_eq!(before["lock"]["kind"], "migra.lock");
        snapshot.graph_id = id("different");
        assert_ne!(
            serde_json::to_value(compilation(&snapshot).unwrap()).unwrap(),
            before
        );
        let cli = serde_json::json!({"version":"1.2.3","release_manifest_ref":{"id":"release-1.2.3","digest":format!("sha256:{}", "01".repeat(32))},"platforms":[{"target":"x86_64-unknown-linux-gnu","archive_digest":format!("sha256:{}", "02".repeat(32)),"executable_digest":format!("sha256:{}", "03".repeat(32))}]});
        let locked = serde_json::json!({"kind":"migra.lock","lock_version":1,"project_id":"project","project_config":{"schema_ref":snapshot.lock.project_config.schema.json(),"normalizer_ref":snapshot.lock.project_config.normalizer.json()},"document_profiles":[],"compiler":snapshot.lock.compiler.json(),"writers":[],"profiles":[],"schemas":snapshot.lock.schemas.json(),"operations":[],"cli":cli});
        snapshot.lock.bytes = crate::codec::canonical_json("migra/lock/1/jcs-rfc8785-v1", &locked)
            .unwrap()
            .bytes;
        assert_eq!(
            serde_json::to_value(lock(&snapshot.lock).unwrap()).unwrap()["cli"],
            cli
        );
        snapshot.lock.project_id = id("different-project");
        assert!(lock(&snapshot.lock).is_err());
    }
    #[test]
    fn unknown_conditions_require_exact_issued_diagnostics_instead_of_synthetic_context() {
        let scalar = c::StandardScalars;
        let hash = scalar
            .digest(name("fixture.plan"), c::DigestAlgorithm::Sha256, [1; 32])
            .unwrap();
        let reference = c::ArtifactRef {
            kind: name("migra.plan"),
            format_revision: scalar.positive_int(1).unwrap(),
            digest: hash,
            byte_length: 0,
        };
        let diagnostic = c::Diagnostic {
            code: name("migra.input.invalid_value"),
            severity: c::Severity::Error,
            message: "Private core reason".into(),
            path: c::Location::None,
            related: vec![],
            redacted_details: BTreeMap::new(),
        };
        let plan = c::BoundPlanCore {
            plan: reference.clone(),
            candidate: reference.clone(),
            intent: c::PlanIntent::Revert {
                change_id: id("change"),
            },
            bindings: vec![],
            plan_inputs: vec![],
            semantic_secrets: vec![],
            conditions: vec![c::NamedCondition {
                id: name("observation"),
                condition: c::Condition::Unknown {
                    diagnostics: vec![diagnostic],
                    evidence: vec![],
                },
            }],
            guard_contracts: vec![],
            policy: reference.clone(),
            execution: reference,
            obligations: vec![],
            recovery_link: None,
            retention: vec![],
        };
        assert!(bound_plan(&plan, &|_| Err(SemanticBridgeError::Unrepresentable)).is_err());
        assert!(
            bound_plan(&plan, &|_| Ok(vec![])).is_err(),
            "issued diagnostics cannot be erased"
        );
        let mut no_diagnostics = plan;
        no_diagnostics.conditions[0].condition = c::Condition::NotChecked {
            reason: name("offline"),
        };
        let converted =
            bound_plan(&no_diagnostics, &|_| panic!("no issued diagnostics needed")).unwrap();
        assert!(matches!(
            converted.conditions[0].condition,
            crate::domain::Condition::NotChecked { .. }
        ));
    }
}
