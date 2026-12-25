//! `migra.lock.json` says which lock its folder uses. A checkout can bring
//! another one at any time, such as after `git pull`. Opening the project then
//! registers that file, so that no command works with an older lock.
use crate::{
    atomic_target::profile::enroll,
    build_artifacts as objects,
    build_command::{effect, retain},
    environment_outcome::Progress,
    initialization_command::Publications,
    local_initialization, lock_command,
};
use migra_app::{
    foundation::{CallContext, PortError},
    storage::ProjectRecordWrite,
};
use migra_authoring::{
    SchemaValidationBytes, compiler::builtin_descriptor_for, frontend::BuiltinTomlFrontend,
};
use migra_contracts::{
    self as w, ConditionStatus,
    codec::CodecFailure,
    commands::{ArtifactDocument, CodecError, LockDocument},
    protocol::ProtocolCodec,
    registry::BuiltinRegistry,
    release::ProfileRef,
    storage::{ResourceState, ResourceSubject},
};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::local_roots::RegisteredLocalRoots;
use migra_platform::{PlatformError, PlatformErrorCode, RelativePath, paths::native_path};
use migra_store::management::LocalManagementStore;

pub(crate) const FILE: &str = "migra.lock.json";
const INVALID: Refusal = (ErrorCode::Conflict, "lock.file-invalid");

/// Why Migra cannot use the lock file of a folder.
type Refusal = (ErrorCode, &'static str);

/// A lock file that belongs to the project.
pub(crate) struct FolderLock {
    reference: w::ArtifactRef,
    bytes: Vec<u8>,
    pub document: Box<LockDocument>,
}

/// A file directly in the folder, as it is now.
pub(crate) struct FolderFile {
    pub bytes: Vec<u8>,
    pub revision: w::Revision,
}

/// Reads the file `name`, or none if the folder has no such file.
pub(crate) fn observe(
    roots: &RegisteredLocalRoots,
    name: &str,
    call: &CallContext,
) -> Result<Option<FolderFile>, ErrorCode> {
    let mut native = local_initialization::native(call);
    native.max_read_bytes = objects::MAX_BYTES;
    native.max_write_bytes = 0;
    let path = RelativePath {
        segments: vec![native_path(name.as_ref())],
    };
    let failed = |error: PlatformError| crate::local_errors::native(&error.code);
    let file = match roots.source().read(path, objects::MAX_BYTES, native) {
        Ok(file) => file,
        Err(error) if error.code == PlatformErrorCode::Missing => return Ok(None),
        Err(error) => return Err(failed(error)),
    };
    let digest = file.digest().map_err(failed)?;
    let bytes = crate::worktree_links::read_all(&file)?;
    let observed = file
        .observe(roots.source_id().as_str().as_bytes(), digest)
        .map_err(failed)?;
    let revision = lock_command::digest(&observed.revision);
    Ok(Some(FolderFile {
        bytes,
        revision: w::Revision(format!("source:{}", &revision.0[7..])),
    }))
}

/// Reads a lock file of `project`.
pub(crate) fn parse<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    project: &str,
    bytes: Vec<u8>,
) -> Result<FolderLock, Refusal> {
    // A newer Migra can add what this one does not know.
    let newer = || {
        let pinned = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|value| semver::Version::parse(value["cli"]["version"].as_str()?).ok());
        let own = semver::Version::parse(env!("CARGO_PKG_VERSION")).expect("package version");
        if pinned.is_some_and(|pinned| pinned > own) {
            (ErrorCode::Conflict, "lock.newer-version")
        } else {
            INVALID
        }
    };
    let reference = w::ArtifactRef {
        kind: "migra.lock".into(),
        format_revision: 1,
        digest: w::codec::domain_digest("migra/lock/1/jcs-rfc8785-v1", &bytes)
            .map_err(|_| INVALID)?,
        byte_length: w::UInt64Decimal(bytes.len().to_string()),
    };
    let decoded = ProtocolCodec::new(registry)
        .verify_artifact(&reference, &bytes, objects::limits())
        .map_err(|_| newer())?;
    let ArtifactDocument::Lock(document) = decoded.value else {
        return Err(INVALID);
    };
    if document.project_id.0 != project {
        return Err((ErrorCode::Conflict, "lock.file-project"));
    }
    Ok(FolderLock {
        reference,
        bytes,
        document,
    })
}

/// The lock file of the folder, if it is another one than the registered lock.
/// A file that Migra cannot use is left to the commands that need it.
pub(crate) async fn changed(
    roots: &RegisteredLocalRoots,
    stores: &LocalManagementStore,
    call: &CallContext,
    publications: &Publications,
) -> Option<FolderLock> {
    let registered = lock_command::registration(roots, stores, call, publications)
        .await
        .ok()?;
    let bytes = observe(roots, FILE, call).ok()??.bytes;
    let digest = w::codec::domain_digest("migra/lock/1/jcs-rfc8785-v1", &bytes).ok()?;
    if digest == registered.payload.digest {
        return None;
    }
    parse(&registry()?, stores.project_id().as_str(), bytes).ok()
}

fn registry() -> Option<BuiltinRegistry<impl Fn(CodecFailure) -> CodecError>> {
    BuiltinRegistry::load(|cause: CodecFailure| CodecError {
        code: cause.code,
        diagnostics: vec![],
    })
    .ok()
}

/// Refuses a folder whose lock file is not the registered lock.
pub(crate) fn check<E: Fn(CodecFailure) -> CodecError>(
    registry: &BuiltinRegistry<E>,
    stores: &LocalManagementStore,
    roots: &RegisteredLocalRoots,
    registered: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    let status = lock_command::file_status(roots, registered, call, publications)?;
    if status == ConditionStatus::Satisfied {
        return Ok(());
    }
    let project = stores.project_id().as_str();
    let (code, label) = match observe(roots, FILE, call) {
        Ok(None) => (ErrorCode::Conflict, "lock.file-missing"),
        Err(code) => (code, "lock.worktree-file"),
        Ok(Some(file)) => match parse(registry, project, file.bytes) {
            Err(refusal) => refusal,
            Ok(lock) => {
                let references = lock.references(registry, publications)?;
                if missing(stores, &references, &[], call)? {
                    (ErrorCode::Conflict, "lock.file-documents")
                } else {
                    (ErrorCode::Unavailable, "lock.file-registration")
                }
            }
        },
    };
    Err(publications.error(code, label))
}

/// Whether a document that a lock names is neither in this home nor `supplied`.
fn missing(
    stores: &LocalManagementStore,
    references: &[ResourceSubject],
    supplied: &[w::ArtifactRef],
    call: &CallContext,
) -> Result<bool, PortError> {
    for subject in references.iter().filter(|subject| !subject.installed()) {
        if matches!(subject, ResourceSubject::Artifact { artifact } if supplied.contains(artifact))
        {
            continue;
        }
        let available = stores
            .observe_resource(subject, call)?
            .is_some_and(|row| matches!(row.state, ResourceState::Available {}));
        if !available {
            return Ok(true);
        }
    }
    Ok(false)
}

impl FolderLock {
    fn references<E: Fn(CodecFailure) -> CodecError>(
        &self,
        registry: &BuiltinRegistry<E>,
        publications: &Publications,
    ) -> Result<Vec<ResourceSubject>, PortError> {
        ProtocolCodec::new(registry)
            .artifact_references(&self.reference, &self.bytes, objects::limits())
            .map_err(|_| publications.error(INVALID.0, INVALID.1))
    }

    /// Makes this the lock of the folder. Every document that it names is a
    /// fixed part of Migra, so a home that never saw this lock gets them too.
    pub(crate) async fn register(
        &self,
        roots: &RegisteredLocalRoots,
        stores: &LocalManagementStore,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<(), PortError> {
        let invalid = || publications.error(ErrorCode::IntegrityFailed, "lock.file-documents");
        let registry = &registry().ok_or_else(invalid)?;
        let mut progress = Progress::default();
        let current = lock_command::registration(roots, stores, call, publications).await?;
        let key = lock_command::worktree_key(roots);
        let folder: c::OperationId = StandardScalars
            .identity("folder-lock".into())
            .expect("fixed operation");
        // A folder can come back to a lock that it had before.
        let operation =
            objects::address(&folder, roots.worktree_id().as_str(), &current.revision.0);
        let operation = objects::address(&operation, "folder-lock", &self.reference.digest.0);

        let frontend = BuiltinTomlFrontend::for_version(
            &self.document.project_config.normalizer_ref.version,
            (),
        )
        .map_err(|_| invalid())?;
        let mut fixed = frontend.fixed_bytes();
        fixed.push(builtin_descriptor_for(&self.document.compiler.version).1);
        let own = w::raw_core::artifact(&self.reference).map_err(|_| invalid())?;
        fixed.push(SchemaValidationBytes {
            reference: own.clone(),
            bytes: self.bytes.clone(),
        });
        let supplied = (fixed.iter())
            .map(|object| w::semantic_json::artifact_ref(&object.reference))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| invalid())?;
        let references = self.references(registry, publications)?;
        if missing(stores, &references, &supplied, call)? {
            let profiles: Vec<_> = (self.document.profiles.iter())
                .map(|profile| ProfileRef {
                    id: profile.profile_id.clone(),
                    revision: profile.runtime_manifest.format_revision,
                    digest: profile.runtime_manifest.digest.clone(),
                })
                .collect();
            enroll(
                registry,
                stores,
                &mut self.document.clone(),
                &profiles,
                &operation,
                progress.reporting(call, publications),
            )
            .await?;
            if missing(stores, &references, &supplied, call)? {
                return Err(publications.error(ErrorCode::Conflict, "lock.file-documents"));
            }
        }
        objects::publish_fixed(
            stores,
            registry,
            &operation,
            &fixed,
            vec![own.clone()],
            progress.reporting(call, publications),
        )
        .await?;
        let pin = retain(
            stores,
            &operation,
            &self.reference,
            call,
            publications,
            &mut progress,
        )
        .await?;
        let schema = registry
            .contract(&w::commands::ContractId {
                kind: self.reference.kind.clone(),
                revision: self.reference.format_revision,
            })
            .map_err(|_| invalid())?;
        let written = stores
            .projects
            .compare_put(ProjectRecordWrite {
                operation_id: objects::address(&operation, "record", ""),
                project_id: stores.project_id().clone(),
                expected: if current.key == key {
                    c::ExpectedRevision::Exact {
                        revision: w::raw_core::revision(&current.revision)
                            .map_err(|_| invalid())?,
                    }
                } else {
                    c::ExpectedRevision::Absent
                },
                key,
                schema: w::raw_core::schema(schema).map_err(|_| invalid())?,
                payload: own,
                references,
                runtime_pin_ids: vec![pin],
                ctx: call.clone(),
            })
            .await;
        if let Err(error) = effect(written, publications, &mut progress) {
            // Another command in this folder can register the same file first.
            let now = lock_command::registration(roots, stores, call, publications).await?;
            if now.payload != self.reference {
                return Err(error);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_authoring::initialization::BuiltinProjectTemplate;

    #[test]
    fn a_lock_file_that_cannot_be_used_has_its_own_reason() {
        let registry = registry().expect("registry");
        let project = StandardScalars.identity("project".into()).unwrap();
        let prepared = BuiltinProjectTemplate::new()
            .and_then(|template| template.prepare(&project, "local", None))
            .unwrap_or_else(|_| panic!("project files"));
        let lock = (prepared.files().iter())
            .find(|file| file.path.segments.last().map(|name| name.as_str()) == Some(FILE))
            .expect("lock file")
            .bytes
            .clone();
        assert!(parse(&registry, "project", lock.clone()).is_ok());
        let refused = |project: &str, bytes: Vec<u8>| {
            parse(&registry, project, bytes)
                .err()
                .map(|(_, label)| label)
                .unwrap_or("accepted")
        };
        assert_eq!(refused("another", lock.clone()), "lock.file-project");
        assert_eq!(refused("project", b"not a lock".to_vec()), INVALID.1);

        // A field that this version does not know can come from a newer one.
        let mut value: serde_json::Value = serde_json::from_slice(&lock).unwrap();
        value["later"] = true.into();
        for (version, label) in [
            (env!("CARGO_PKG_VERSION"), INVALID.1),
            ("999.0.0", "lock.newer-version"),
        ] {
            value["cli"] = serde_json::json!({"version": version});
            let bytes = serde_json::to_vec(&value).unwrap();
            assert_eq!(refused("project", bytes), label);
        }
    }
}
