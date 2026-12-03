//! Compile exact, already captured source and lock bytes to publishable objects.
use crate::{
    SchemaValidationBytes, TomlFrontend,
    backend::FixedBackend,
    compiler::{ChangeCompiler, CompileFailure},
    lowering::FixedInputs,
    schema::name,
};
use migra_app::{
    authoring::{CompileOutcome, CompileRequest},
    foundation::{CallContext, PortError},
};
use migra_contracts::{domain, semantic_json::SemanticBridgeError};
use migra_core::{self as c, FixedDataValidator};

pub struct FrozenChange {
    pub entry: c::VirtualPath,
    pub files: Vec<FrozenFile>,
    pub source_revision: c::Revision,
    pub lock: c::LockSnapshot,
    pub graph_id: c::GraphId,
    pub build_inputs: Vec<c::CompileInput>,
}

pub struct FrozenFile {
    pub path: c::VirtualPath,
    pub role: c::SourceRole,
    pub bytes: Vec<u8>,
}

pub struct StaticCandidate {
    pub bundle: Box<c::CandidateBundle>,
    pub objects: Vec<SchemaValidationBytes>,
    pub compilation_digest: c::Digest,
}

pub fn compile(
    frontend: &impl TomlFrontend,
    reader: c::ReaderProfile,
    change: FrozenChange,
    mut fixed: Vec<SchemaValidationBytes>,
    lowering: &FixedInputs,
    context: CallContext,
    diagnostics: impl Fn(&c::Diagnostics) -> Result<domain::Diagnostics, SemanticBridgeError>
    + Send
    + Sync,
    failure: impl Fn(CompileFailure) -> PortError + Send + Sync,
    domain_error: impl Fn(c::DomainViolation) -> PortError,
) -> Result<StaticCandidate, PortError> {
    fixed.push(SchemaValidationBytes {
        reference: change.lock.artifact.clone(),
        bytes: change.lock.bytes.clone(),
    });
    let backend = FixedBackend::new(
        reader,
        change.lock.schemas.clone(),
        fixed,
        context.budget.clone(),
        diagnostics,
    )
    .map_err(&domain_error)?;
    let files = change
        .files
        .into_iter()
        .map(|file| {
            let domain = name(match file.role {
                c::SourceRole::Document => "migra/source/document/1",
                c::SourceRole::Native => "migra/source/native/1",
                c::SourceRole::Dataset => "migra/source/dataset/1",
            });
            Ok(c::SourceFile {
                digest: backend.digest_bytes(&domain, &file.bytes)?,
                path: file.path,
                role: file.role,
                bytes: file.bytes,
            })
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(&domain_error)?;
    let mut source = c::SourceSnapshot {
        files,
        entry: change.entry,
        source_digest: change.lock.artifact.digest.clone(),
        source_revision: change.source_revision,
    };
    source.source_digest = backend
        .project(c::FixedProjection::SourceClosure(&source))
        .map_err(&domain_error)?
        .0
        .digest;
    let policy = c::ValidationPolicy {
        validator: backend.validator().clone(),
        lock_schema: backend
            .compilation_schema("migra.lock")
            .map_err(&domain_error)?,
        recipe_schema: backend
            .compilation_schema("migra.ir")
            .map_err(&domain_error)?,
        candidate_schema: backend
            .compilation_schema("migra.candidate")
            .map_err(&domain_error)?,
        source_budget: c::ResourceBudget {
            limits: ["source.files", "source.bytes", "source.file_bytes"]
                .into_iter()
                .map(|key| {
                    let key = name(key);
                    let limit = context.budget.limits.get(&key).copied().unwrap_or(0);
                    (key, limit)
                })
                .collect(),
        },
    };
    let mut snapshot = c::CompilationSnapshot {
        source,
        project_id: change.lock.project_id.clone(),
        lock: change.lock,
        graph_id: change.graph_id,
        build_inputs: change.build_inputs,
        snapshot_digest: policy.lock_schema.digest.clone(),
    };
    snapshot.snapshot_digest = backend
        .project(c::FixedProjection::Compilation(&snapshot))
        .map_err(&domain_error)?
        .0
        .digest;
    let compilation_digest = snapshot.snapshot_digest.clone();
    let compiler = ChangeCompiler::new(frontend, &backend, lowering, &policy, failure);
    match compiler.compile(CompileRequest {
        context,
        snapshot,
        writer: c::WriterInput::StaticOnly,
    }) {
        CompileOutcome::Compiled { bundle, .. } => Ok(StaticCandidate {
            bundle,
            objects: backend.fixed_bytes(),
            compilation_digest,
        }),
        CompileOutcome::Rejected { error } => Err(error),
        CompileOutcome::WriterRequired { .. } => {
            unreachable!("the static compiler cannot run a writer")
        }
    }
}
