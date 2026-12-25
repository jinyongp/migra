//! What a run leaves in the database that it changes: its own record, and every
//! document that the record names. A Migra home that did not do the run reads
//! them back, so that it continues from the same history. Whether a run
//! committed is the database's own result, never something stated here.
use crate::{
    archive_file, build_artifacts as objects, environment_outcome::OperationContext,
    initialization_command::Publications, plan_command, plan_publication,
    plan_selection::RegisteredSelection, run_store,
};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::ProjectRecordRead,
};
use migra_contracts::{
    self as w, ArtifactRef, BindingIdentity, BlobRef, Digest, Nullable, OpaqueId,
    cli::{BoundSelectionView, PlanRecord, SelectionInput, SelectionResolved, TargetState},
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError},
    domain::BoundPlanManifest,
    execution::{RetainedRun, RetainedRunState},
    protocol::{FrozenProtocolArtifact, ProtocolCodec},
    registry::BuiltinRegistry,
    storage::{ResourceState, ResourceSubject},
};
use migra_core::{BootstrapBinding, ErrorCode};
use migra_store::management::LocalManagementStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io::{Read, Write},
    time::{Duration, Instant},
};

/// More than any plan names. A database that asks for more is not read.
const MAX_DOCUMENTS: usize = 4096;
const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Named bodies for the database: records of runs under their run IDs, and
/// compressed documents under their digests, dependencies first.
#[derive(Default)]
pub(crate) struct Evidence {
    pub runs: Vec<(String, Vec<u8>)>,
    pub documents: Vec<(String, Vec<u8>)>,
    /// Names that the database has already. A document's name stands for all
    /// that the document names in turn.
    kept: HashSet<String>,
}

impl Evidence {
    /// Evidence for a database that has `kept` already.
    pub(crate) fn beside(kept: HashSet<String>) -> Self {
        Self {
            kept,
            ..Self::default()
        }
    }

    fn size(&self) -> usize {
        let bodies = self.documents.iter().chain(&self.runs);
        bodies.map(|(_, body)| body.len()).sum()
    }

    /// Every body in the order in which it is added.
    pub(crate) fn bodies(self) -> Vec<(String, Vec<u8>)> {
        let mut bodies = self.documents;
        bodies.extend(self.runs);
        bodies
    }
}

/// A committed run as its database records it.
pub(crate) struct Committed {
    pub run: String,
    pub record: Vec<u8>,
    pub revision: i64,
    /// The run created the authority.
    pub created: bool,
    /// The receipt that the database names.
    pub receipt: Digest,
}

fn invalid(publications: &Publications) -> PortError {
    publications.error(ErrorCode::IntegrityFailed, "history.evidence")
}

fn too_large(publications: &Publications) -> PortError {
    publications.error(ErrorCode::BudgetExceeded, "history.evidence")
}

fn digest(member: &ResourceSubject) -> Option<&Digest> {
    match member {
        ResourceSubject::Artifact { artifact } => Some(&artifact.digest),
        ResourceSubject::Blob { blob } => Some(&blob.digest),
        _ => None,
    }
}

fn length(member: &ResourceSubject) -> Option<u64> {
    match member {
        ResourceSubject::Artifact { artifact } => artifact.byte_length.0.parse().ok(),
        ResourceSubject::Blob { blob } => blob.byte_length.0.parse().ok(),
        _ => None,
    }
}

/// The documents an artifact names, without what an installation provides.
fn members<E: Fn(CodecFailure) -> CodecError>(
    protocol: &ProtocolCodec<'_, E>,
    artifact: &ArtifactRef,
    bytes: &[u8],
) -> Option<Vec<ResourceSubject>> {
    let members = (protocol.artifact_references(artifact, bytes, objects::limits())).ok()?;
    let mut members: Vec<_> = (members.into_iter())
        .filter(|member| !member.installed())
        .collect();
    members.dedup();
    members
        .iter()
        .all(|member| digest(member).is_some())
        .then_some(members)
}

/// What the database keeps under the ID of a run.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Recorded {
    format_revision: u32,
    run: RetainedRun,
    /// By which a home finds and shows the plan of the run.
    plan: PlanRecord,
}

impl Recorded {
    const FORMAT: u32 = 1;

    fn read(bytes: &[u8], publications: &Publications) -> Result<Self, PortError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| invalid(publications))?;
        if (value["format_revision"].as_u64()).is_some_and(|format| format > Self::FORMAT.into()) {
            return Err(publications.error(ErrorCode::Unsupported, "history.newer-version"));
        }
        serde_json::from_value(value)
            .ok()
            .filter(|recorded: &Self| recorded.format_revision == Self::FORMAT)
            .ok_or_else(|| invalid(publications))
    }
}

/// The effect that the recorded run committed.
pub(crate) fn effect(
    record: &[u8],
    publications: &Publications,
) -> Result<Option<OpaqueId>, PortError> {
    Ok(Recorded::read(record, publications)?.run.effect_id)
}

/// How this home selects the database. A record of another home names that
/// home's own target and environment.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    pub requested: &'a SelectionInput,
    pub registration: &'a RegisteredSelection,
}

impl Reader<'_> {
    fn select(&self, selection: &mut SelectionResolved) -> Option<()> {
        let TargetState::Active {
            connection_revision,
            ..
        } = &self.registration.target.record.state
        else {
            return None;
        };
        let selected = &self.registration.selected;
        let nullable = |id: Option<&OpaqueId>| id.cloned().map_or(Nullable::Null, Nullable::Value);
        selection.requested = self.requested.clone();
        selection.environment_id = nullable(selected.environment.as_ref().map(|(id, _)| id));
        selection.binding_id = nullable(selected.binding.as_ref().map(|(id, _)| id));
        selection.binding_revision = (selected.binding.as_ref())
            .map_or(Nullable::Null, |(_, revision)| {
                Nullable::Value(revision.clone())
            });
        selection.target_ref = selected.target.clone();
        selection.target_binding_revision = self.registration.target.revision.clone();
        selection.connection_revision = connection_revision.clone();
        Some(())
    }
}

/// What `run` needs here: its plan, its runtime, and what the plan's record names.
fn roots(run: &RetainedRun, plan: Vec<ResourceSubject>) -> Vec<ResourceSubject> {
    let own = [&run.plan, &run.runtime].map(|artifact| ResourceSubject::Artifact {
        artifact: artifact.clone(),
    });
    own.into_iter().chain(plan).collect()
}

fn compress(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes)?;
    encoder.finish()
}

fn decompress(body: &[u8], length: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    ZlibDecoder::new(body)
        .take(length.checked_add(1)?)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 == length).then_some(bytes)
}

/// Adds `run` to `evidence`, with every document it names that the database
/// does not have. `false` when the run uses a protected value, which stays in
/// its own home.
pub(crate) async fn add<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    run: &RetainedRun,
    evidence: &mut Evidence,
    call: &CallContext,
    publications: &Publications,
) -> Result<bool, PortError> {
    enum Step {
        Read(ResourceSubject),
        Add(String, Vec<u8>),
    }
    let invalid = || invalid(publications);
    let protocol = ProtocolCodec::new(registry);
    let mut seen = HashSet::new();
    let mut documents = Vec::new();
    let mut total = 0;
    let plan = (stores.projects)
        .read(ProjectRecordRead {
            project_id: stores.project_id().clone(),
            key: plan_command::key(&run.plan_id),
            ctx: call.clone(),
        })
        .await?
        .ok_or_else(|| publications.error(ErrorCode::NotFound, "history.evidence"))?
        .payload;
    let bytes = objects::read(stores, &plan, call, publications).await?;
    let named = members(&protocol, &plan, &bytes).ok_or_else(invalid)?;
    let plan = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let mut steps: Vec<_> = roots(run, named).into_iter().map(Step::Read).collect();
    while let Some(step) = steps.pop() {
        let member = match step {
            Step::Read(member) => member,
            Step::Add(name, body) => {
                documents.push((name, body));
                continue;
            }
        };
        let name = digest(&member).ok_or_else(invalid)?.0.clone();
        if evidence.kept.contains(&name) || !seen.insert(name.clone()) {
            continue;
        }
        total += length(&member).ok_or_else(invalid)?;
        if seen.len() > MAX_DOCUMENTS || total > MAX_BYTES {
            return Err(too_large(publications));
        }
        let (bytes, named) = match &member {
            ResourceSubject::Artifact { artifact } => {
                let bytes = objects::read(stores, artifact, call, publications).await?;
                if archive_file::protected(&protocol, artifact, &bytes).ok_or_else(invalid)? {
                    return Ok(false);
                }
                let named = members(&protocol, artifact, &bytes).ok_or_else(invalid)?;
                (bytes, named)
            }
            ResourceSubject::Blob { blob } => {
                let blob = w::raw_core::blob(blob).map_err(|_| invalid())?;
                let bytes = archive_file::read_blob(stores, blob, call, publications).await?;
                (bytes, vec![])
            }
            _ => return Err(invalid()),
        };
        let body = compress(&bytes).map_err(|_| invalid())?;
        steps.push(Step::Add(name, body));
        steps.extend(named.into_iter().map(Step::Read));
    }
    let record = Recorded {
        format_revision: Recorded::FORMAT,
        run: RetainedRun {
            state: RetainedRunState::Dispatching {},
            previous: None,
            ..run.clone()
        },
        plan,
    };
    let record = serde_json::to_vec(&record).map_err(|_| invalid())?;
    evidence.kept.extend(seen);
    evidence.documents.extend(documents);
    evidence.runs.push((run.run_id.0.clone(), record));
    Ok(true)
}

/// Adds the runs of `committed` that the database keeps no record of, as far
/// as this home knows them. Migra 0.5.0 and older kept none. What does not fit
/// into `limit` bytes, or is not read until `deadline`, is added with a later
/// run.
pub(crate) async fn add_earlier<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    committed: impl IntoIterator<Item = String>,
    evidence: &mut Evidence,
    (limit, deadline): (usize, Instant),
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    let own = evidence.size();
    for id in committed {
        if Instant::now() >= deadline || evidence.size() - own >= limit {
            break;
        }
        let id = OpaqueId(id);
        let Some(stored) = run_store::read(registry, stores, &id, call, publications).await? else {
            continue;
        };
        if !matches!(stored.run.state, RetainedRunState::Committed { .. }) {
            continue;
        }
        match add(registry, stores, &stored.run, evidence, call, publications).await {
            Ok(_) => {}
            // This home no longer has all of it, or it is too large to keep.
            // Neither may stop the new run.
            Err(error) if matches!(error.code, ErrorCode::NotFound | ErrorCode::BudgetExceeded) => {
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Whether `plan` changes `database` and nothing else.
fn plans_for(plan: &BoundPlanManifest, database: &BootstrapBinding) -> bool {
    let [binding] = plan.bindings.as_slice() else {
        return false;
    };
    let planned = match &binding.identity {
        BindingIdentity::DatabaseGraph { history, .. } => [
            &history.physical_target_id,
            &history.target_incarnation,
            &history.project_id,
        ],
        BindingIdentity::DatabaseScope {
            physical_target_id,
            incarnation,
            project_id,
            ..
        } => [physical_target_id, incarnation, project_id],
        _ => return false,
    };
    planned.map(|id| id.0.as_str())
        == [
            database.observed_physical_target_id.as_str(),
            database.intended_incarnation.as_str(),
            database.context.project_id.as_str(),
        ]
}

/// Which of `committed` this home has to import, and which it cannot because
/// the database keeps no record of them.
pub(crate) async fn unknown<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    committed: impl IntoIterator<Item = String>,
    recorded: &HashSet<String>,
    database: &BootstrapBinding,
    call: &CallContext,
    publications: &Publications,
) -> Result<(Vec<String>, Vec<OpaqueId>), PortError> {
    let mut import = Vec::new();
    let mut missing = Vec::new();
    for id in committed {
        let id = OpaqueId(id);
        if let Some(stored) = run_store::read(registry, stores, &id, call, publications).await? {
            let run = &stored.run;
            // Migra 0.5.0 and older gave two databases the same run ID when
            // two homes used the same request ID.
            if id == run_store::request_run_id(&run.request_id) {
                let ArtifactDocument::Plan(plan) =
                    objects::document(stores, registry, &run.plan, call, publications).await?
                else {
                    return Err(invalid(publications));
                };
                if !plans_for(&plan, database) {
                    return Err(publications.error(ErrorCode::Conflict, "history.run-id"));
                }
            }
            // `run reconcile` settles a run whose outcome is unknown.
            if run_store::uncertain(&run.state)
                || matches!(run.state, RetainedRunState::Committed { .. })
            {
                continue;
            }
        }
        if recorded.contains(&id.0) {
            import.push(id.0);
        } else {
            missing.push(id);
        }
    }
    Ok((import, missing))
}

fn record<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    plan: &PlanRecord,
    publications: &Publications,
) -> Result<FrozenProtocolArtifact, PortError> {
    objects::freeze(
        registry,
        "migra.plan_record",
        serde_json::to_value(plan).map_err(|_| invalid(publications))?,
        publications,
    )
}

/// The record by which this home shows the plan of `run`, unless it has one.
/// The request ID of the plan can belong to another plan here, which keeps it.
/// Then the plan goes by the ID of the run.
async fn local_plan<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reader: Reader<'_>,
    run: &mut RetainedRun,
    mut plan: PlanRecord,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<FrozenProtocolArtifact>, PortError> {
    let invalid = || invalid(publications);
    for request in [plan.request_id.clone(), run.run_id.clone()] {
        plan.id = w::raw_core::identity(&request)
            .map(|request| plan_publication::id(&request))
            .map_err(|_| invalid())?;
        plan.request_id = request;
        run.plan_id = plan.id.clone();
        let row = (stores.projects)
            .read(ProjectRecordRead {
                project_id: stores.project_id().clone(),
                key: plan_command::key(&plan.id),
                ctx: call.clone(),
            })
            .await?;
        let Some(row) = row else {
            let BoundSelectionView::Database { selection } = &mut plan.selection else {
                return Err(invalid());
            };
            reader.select(selection).ok_or_else(invalid)?;
            return record(registry, &plan, publications).map(Some);
        };
        let ArtifactDocument::PlanRecord(local) =
            objects::document(stores, registry, &row.payload, call, publications).await?
        else {
            return Err(invalid());
        };
        if local.manifest == plan.manifest {
            return Ok(None);
        }
    }
    Err(invalid())
}

/// Records runs of other Migra homes here, as committed in `database`.
/// `documents` reads bodies from it by name.
pub(crate) async fn import<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    reader: Reader<'_>,
    (database, committed): (&BootstrapBinding, &[Committed]),
    documents: &mut impl AsyncFnMut(Vec<String>) -> Result<Vec<(String, Vec<u8>)>, PortError>,
    reporting: OperationContext<'_>,
) -> Result<(), PortError> {
    let OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let invalid = || invalid(publications);
    let protocol = ProtocolCodec::new(registry);
    let mut runs = Vec::with_capacity(committed.len());
    let mut wanted = Vec::new();
    for committed in committed {
        let Recorded { run, plan, .. } = Recorded::read(&committed.record, publications)?;
        if run.run_id.0 != committed.run
            || !run_store::has_own_id(&run)
            || run.project_id.0 != stores.project_id().as_str()
            || run.effect_id.is_none()
            || !matches!(run.state, RetainedRunState::Dispatching {})
            || plan.id != run.plan_id
            || plan.manifest != run.plan
            || plan.project_id != run.project_id
        {
            return Err(invalid());
        }
        let original = record(registry, &plan, publications)?;
        let named =
            members(&protocol, original.artifact(), original.bytes()).ok_or_else(invalid)?;
        wanted.extend(roots(&run, named));
        runs.push((run, plan));
    }
    let Some((first, _)) = runs.first() else {
        return Ok(());
    };
    let operation = w::raw_core::identity(&first.run_id).map_err(|_| invalid())?;
    // What an interrupted import left must not decide this one.
    let operation = objects::address(&operation, "import", call.correlation_id.as_str());
    let found = fetch(
        registry,
        stores,
        (wanted, runs.len()),
        documents,
        call,
        publications,
    )
    .await?;
    for (blob, bytes) in &found.blobs {
        crate::documents::mutation::upload(
            stores,
            &operation,
            blob,
            bytes,
            call,
            publications,
            progress,
        )
        .await?;
    }
    for artifact in &found.artifacts {
        publish(
            registry,
            stores,
            &operation,
            artifact,
            progress.reporting(call, publications),
        )
        .await?;
    }
    for (committed, (mut run, plan)) in committed.iter().zip(runs) {
        let ArtifactDocument::Plan(manifest) =
            objects::document(stores, registry, &run.plan, call, publications).await?
        else {
            return Err(invalid());
        };
        // Else the run would count in the history of another database.
        if !plans_for(&manifest, database) {
            return Err(invalid());
        }
        let bootstrap = if committed.created {
            // The plan's policy in PostgreSQL, and its guard in SQLite and D1.
            let manifest = std::iter::once(&manifest.policy)
                .chain(&manifest.guard_contracts)
                .find(|artifact| artifact.kind == "migra.authority_bootstrap");
            Some(manifest.ok_or_else(invalid)?.clone())
        } else {
            None
        };
        let receipt = run_store::receipt(&run, Some(committed.revision), bootstrap);
        let receipt = objects::freeze(
            registry,
            "migra.plan_run_receipt",
            serde_json::to_value(receipt).map_err(|_| invalid())?,
            publications,
        )?;
        if committed.receipt != receipt.artifact().digest {
            return Err(invalid());
        }
        publish(
            registry,
            stores,
            &operation,
            &receipt,
            progress.reporting(call, publications),
        )
        .await?;
        run.state = RetainedRunState::Committed {
            receipt: receipt.artifact().clone(),
        };
        let plan = local_plan(registry, stores, reader, &mut run, plan, call, publications).await?;
        run_store::import(
            registry,
            stores,
            run,
            plan.as_ref(),
            progress.reporting(call, publications),
        )
        .await?;
    }
    Ok(())
}

struct Found {
    blobs: Vec<(BlobRef, Vec<u8>)>,
    /// Dependencies first.
    artifacts: Vec<FrozenProtocolArtifact>,
}

/// Every document that this home needs for `runs` runs and does not have. Each
/// request reads what the documents of the one before name, for all runs.
async fn fetch<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    (mut level, runs): (Vec<ResourceSubject>, usize),
    documents: &mut impl AsyncFnMut(Vec<String>) -> Result<Vec<(String, Vec<u8>)>, PortError>,
    call: &CallContext,
    publications: &Publications,
) -> Result<Found, PortError> {
    let invalid = || invalid(publications);
    let protocol = ProtocolCodec::new(registry);
    let mut seen = HashSet::new();
    let mut total = 0;
    let mut blobs = Vec::new();
    let mut artifacts = BTreeMap::new();
    while !level.is_empty() {
        let mut wanted = BTreeMap::new();
        for member in std::mem::take(&mut level) {
            let name = digest(&member).ok_or_else(invalid)?.0.clone();
            if seen.contains(&name) || available(stores, &member, call)? {
                continue;
            }
            total += length(&member).ok_or_else(invalid)?;
            seen.insert(name.clone());
            if seen.len() > MAX_DOCUMENTS * runs || total > MAX_BYTES * runs as u64 {
                return Err(too_large(publications));
            }
            wanted.insert(name, member);
        }
        if wanted.is_empty() {
            break;
        }
        let mut bodies: BTreeMap<_, _> = (documents(wanted.keys().cloned().collect()).await?)
            .into_iter()
            .collect();
        for (name, member) in wanted {
            let body = bodies.remove(&name).ok_or_else(invalid)?;
            let bytes = length(&member)
                .and_then(|length| decompress(&body, length))
                .ok_or_else(invalid)?;
            match member {
                ResourceSubject::Blob { blob } => {
                    if w::codec::sha256(&bytes) != blob.digest {
                        return Err(invalid());
                    }
                    blobs.push((blob, bytes));
                }
                ResourceSubject::Artifact { artifact } => {
                    let Ok(frozen) = protocol.freeze_artifact(&artifact, &bytes, objects::limits())
                    else {
                        return Err(unreadable(&artifact, &bytes, publications));
                    };
                    let named = members(&protocol, &artifact, &bytes).ok_or_else(invalid)?;
                    let names: BTreeSet<_> = (named.iter().filter_map(digest))
                        .map(|digest| digest.0.clone())
                        .collect();
                    level.extend(named);
                    artifacts.insert(name, (frozen, names));
                }
                _ => return Err(invalid()),
            }
        }
    }
    let mut ordered = Vec::with_capacity(artifacts.len());
    let mut entered = HashSet::new();
    let mut steps: Vec<_> = artifacts.keys().map(|name| (name.clone(), false)).collect();
    while let Some((name, named_first)) = steps.pop() {
        if named_first {
            ordered.extend(artifacts.remove(&name).map(|(frozen, _)| frozen));
        } else if entered.insert(name.clone())
            && let Some((_, names)) = artifacts.get(&name)
        {
            steps.push((name, true));
            steps.extend(names.iter().map(|name| (name.clone(), false)));
        }
    }
    Ok(Found {
        blobs,
        artifacts: ordered,
    })
}

/// A later Migra can write what this one does not know. Then the bytes are
/// still those that their digest names.
fn unreadable(artifact: &ArtifactRef, bytes: &[u8], publications: &Publications) -> PortError {
    let intact = (artifact.kind.strip_prefix("migra."))
        .map(|kind| format!("migra/{kind}/{}/jcs-rfc8785-v1", artifact.format_revision))
        .and_then(|domain| w::codec::domain_digest(&domain, bytes).ok())
        .is_some_and(|digest| digest == artifact.digest);
    if intact {
        publications.error(ErrorCode::Unsupported, "history.newer-version")
    } else {
        invalid(publications)
    }
}

fn available(
    stores: &LocalManagementStore,
    member: &ResourceSubject,
    call: &CallContext,
) -> Result<bool, PortError> {
    Ok(stores
        .observe_resource(member, call)?
        .is_some_and(|resource| matches!(resource.state, ResourceState::Available {})))
}

/// Another command can import the same run at the same time. Whoever stores a
/// document first stores it for both.
async fn publish<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    operation: &migra_core::OperationId,
    artifact: &FrozenProtocolArtifact,
    reporting: OperationContext<'_>,
) -> Result<(), PortError> {
    let OperationContext {
        call,
        publications,
        progress,
    } = reporting;
    let subject = ResourceSubject::Artifact {
        artifact: artifact.artifact().clone(),
    };
    if available(stores, &subject, call)? {
        return Ok(());
    }
    let Err(error) = objects::publish(
        stores,
        registry,
        operation,
        artifact,
        call,
        publications,
        progress,
    )
    .await
    else {
        return Ok(());
    };
    if error.code == ErrorCode::Conflict {
        for _ in 0..40 {
            if available(stores, &subject, call)? {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_is_read_only_at_the_length_that_its_reference_names() {
        let bytes = b"{\"schema\":\"public\"}".repeat(1000);
        let body = compress(&bytes).unwrap();
        assert!(body.len() < bytes.len() / 10);
        let length = bytes.len() as u64;
        assert_eq!(decompress(&body, length).unwrap(), bytes);
        assert!(decompress(&body, length - 1).is_none());
        assert!(decompress(&body, length + 1).is_none());
        assert!(decompress(&body[..body.len() / 2], length).is_none());
        assert!(decompress(b"not compressed", length).is_none());
    }
}
