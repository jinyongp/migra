//! An owner-enrolled fixture grants exclusive local test access to one exact
//! target incarnation. The adapter separately establishes live isolation.
use crate::local_roots::RegisteredLocalRoots;
use migra_contracts::{self as w, ArtifactRef, OpaqueId, cli::SelectionInput};
use migra_core::{ErrorCode, ProjectId, ScalarSemantics, StandardScalars};
use migra_platform::{
    NativePath, PlatformContext, PlatformError, PlatformErrorCode, ReadOpen, RelativePath,
    RootMode,
    unix::catalog::{ManagedDirectory, ResourceWriterGuard},
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureRegistration {
    pub fixture_id: OpaqueId,
    pub project_id: OpaqueId,
    pub worktree_id: OpaqueId,
    pub selection: SelectionInput,
    pub physical_target_id: OpaqueId,
    pub target_incarnation: OpaqueId,
    pub suite: ArtifactRef,
    pub valid_until: w::foundation::Timestamp,
}

pub struct FixtureLease {
    pub registration: FixtureRegistration,
    pub enrollment: w::Digest,
    directory: ManagedDirectory,
    original: Vec<u8>,
    _guard: ResourceWriterGuard,
}

pub fn enrollment_key(project: &ProjectId, fixture: &OpaqueId) -> Result<String, ErrorCode> {
    w::raw_core::identity::<migra_core::identity::Fixture>(fixture)
        .map_err(|_| ErrorCode::InvalidInput)?;
    w::codec::canonical_json(
        "migra/fixture-enrollment/1/jcs-rfc8785-v1",
        &serde_json::json!({"project_id": project.as_str(), "fixture_id": fixture}),
    )
    .map(|document| document.digest.0[7..].to_owned())
    .map_err(|_| ErrorCode::InvalidInput)
}

impl FixtureLease {
    pub fn open(
        roots: &RegisteredLocalRoots,
        project: &ProjectId,
        fixture: &OpaqueId,
        suite: &ArtifactRef,
        context: &PlatformContext,
    ) -> Result<Self, ErrorCode> {
        let key = enrollment_key(project, fixture)?;
        let directory = roots
            .state()
            .open_private_child("fixtures", RootMode::ExistingReadOnly, context)
            .and_then(|directory| {
                directory.open_private_child(&key, RootMode::ExistingReadOnly, context)
            })
            .map_err(platform)?;
        let original = read(&directory, context).map_err(platform)?;
        let limits = w::commands::CodecLimits {
            max_bytes: w::UInt64Decimal("16384".into()),
            max_depth: 16,
            max_items: w::UInt64Decimal("256".into()),
        };
        let value =
            w::codec::parse_json(&original, &limits).map_err(|_| ErrorCode::IntegrityFailed)?;
        let registration: FixtureRegistration =
            serde_json::from_value(value).map_err(|_| ErrorCode::IntegrityFailed)?;
        if registration.fixture_id != *fixture
            || registration.project_id.0 != project.as_str()
            || registration.worktree_id.0 != roots.worktree_id().as_str()
            || registration.suite != *suite
            || registration.selection.target.is_none()
            || registration.selection.scope.is_none()
            || registration.selection.graph.is_none()
            || registration.selection.env.is_some()
            || registration.selection.binding.is_some()
        {
            return Err(ErrorCode::Denied);
        }
        let address = w::codec::canonical_json(
            "migra/fixture-lease/1/jcs-rfc8785-v1",
            &serde_json::json!({
                "physical_target_id": registration.physical_target_id,
                "target_incarnation": registration.target_incarnation,
            }),
        )
        .map_err(|_| ErrorCode::IntegrityFailed)?;
        let _guard = roots
            .state()
            .acquire_resource_writer(&address.digest.0[7..], context)
            .map_err(platform)?;
        let lease = Self {
            registration,
            enrollment: w::codec::sha256(&original),
            directory,
            original,
            _guard,
        };
        lease.revalidate(context)?;
        Ok(lease)
    }

    pub fn revalidate(&self, context: &PlatformContext) -> Result<(), ErrorCode> {
        let expiry = StandardScalars
            .timestamp(self.registration.valid_until.0.clone())
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        if expiry
            <= crate::clock::observe()
                .map_err(|_| ErrorCode::Unavailable)?
                .utc
        {
            return Err(ErrorCode::Denied);
        }
        if read(&self.directory, context).map_err(platform)? != self.original {
            return Err(ErrorCode::Conflict);
        }
        Ok(())
    }
}

fn read(directory: &ManagedDirectory, context: &PlatformContext) -> Result<Vec<u8>, PlatformError> {
    let mut reader = directory.private_input(ReadOpen {
        relative: RelativePath {
            segments: vec![NativePath::Unix {
                bytes: b"enrollment.json".to_vec(),
            }],
        },
        expected_identity: None,
        max_bytes: 16_384,
        ctx: PlatformContext {
            operation_id: migra_platform::NativeOperationId(context.operation_id.0.clone()),
            deadline_monotonic_ns: context.deadline_monotonic_ns,
            max_read_bytes: context.max_read_bytes,
            max_write_bytes: 0,
            max_entries: context.max_entries,
            max_processes: 0,
        },
    })?;
    let mut bytes = vec![0; reader.byte_length() as usize];
    let mut position = 0;
    while position != bytes.len() {
        position += reader.read_into(&mut bytes[position..])?;
    }
    reader.finish()?;
    Ok(bytes)
}

fn platform(error: PlatformError) -> ErrorCode {
    match error.code {
        PlatformErrorCode::Missing => ErrorCode::NotFound,
        PlatformErrorCode::PermissionDenied => ErrorCode::Denied,
        PlatformErrorCode::IdentityChanged => ErrorCode::Conflict,
        PlatformErrorCode::BudgetExceeded => ErrorCode::BudgetExceeded,
        PlatformErrorCode::Corrupt | PlatformErrorCode::InvalidPath => ErrorCode::IntegrityFailed,
        _ => ErrorCode::Unavailable,
    }
}
