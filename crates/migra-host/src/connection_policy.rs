//! Host-owned PostgreSQL observation admission over exact target and secret scopes.
use crate::{
    authorization::{AuthenticatedSubject, AuthorizationSource},
    clock,
};
use migra_app::foundation::{CallContext, PortError, PortFuture};
use migra_contracts::{self as w, commands::CodecLimits};
use migra_core::*;
use migra_platform::{
    self as p, NativeOperationId, PlatformContext, PlatformErrorCode, ReadOpen, RelativePath,
    RootMode, local::catalog::ManagedDirectory, paths::native_path,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionPolicy {
    pub project_id: w::OpaqueId,
    pub scope_id: w::OpaqueId,
    pub target: w::execution::InspectionTarget,
    /// Without one, the registered host is looked up for each connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    /// Without one, the connection is plaintext to a loopback address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_authority: Option<w::BlobRef>,
    pub trust_ref: String,
    pub secret_ref: String,
    pub credential_provider_id: String,
    pub secret_provider: w::ArtifactRef,
    pub minimum_server_version: u32,
    pub valid_until: w::domain::Timestamp,
    #[serde(default)]
    pub dispatch_graphs: Vec<w::OpaqueId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapGrant>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapGrant {
    pub graph_id: w::OpaqueId,
    pub incarnation: w::OpaqueId,
}

/// Operator file beside `policy.json` that allows ledger reads outside the
/// registered schemas.
pub const EXTERNAL_HISTORY_POLICY: &str = "external-history-policy.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalHistoryPolicy {
    format_revision: u32,
    target_binding: w::ArtifactRef,
    target_revision: w::Revision,
    graph_id: w::OpaqueId,
    valid_until: w::domain::Timestamp,
    tables: Vec<AllowedLedgerTable>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AllowedLedgerTable {
    pub schema: String,
    pub table: String,
    pub columns: Vec<String>,
}

/// A current external history allowance and the digest of its canonical file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalHistoryAllowance {
    pub digest: w::Digest,
    pub tables: Vec<AllowedLedgerTable>,
}

/// Operator file beside `policy.json` that allows running reviewed SQL files
/// and recording them in one history table, inside or outside the registered
/// schemas.
pub const SQL_FILE_POLICY: &str = "sql-file-policy.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SqlFilePolicy {
    pub format_revision: u32,
    pub target_binding: w::ArtifactRef,
    pub target_revision: w::Revision,
    pub graph_id: w::OpaqueId,
    pub valid_until: w::domain::Timestamp,
    pub ledger: SqlFileLedger,
    /// The files may change roles, which the whole server shares.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub roles: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SqlFileLedger {
    pub schema: String,
    pub table: String,
}

/// A current SQL file allowance and the digest of its canonical file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlFileAllowance {
    pub digest: w::Digest,
    pub ledger: SqlFileLedger,
    pub roles: bool,
}

fn table_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= 63 && !value.contains('\0')
}

pub struct RegisteredConnectionPolicy {
    state: Arc<ManagedDirectory>,
    key: String,
    original: Vec<u8>,
    document: ConnectionPolicy,
}

impl RegisteredConnectionPolicy {
    pub fn load(
        state: Arc<ManagedDirectory>,
        project: &ProjectId,
        target: &RegisteredTargetId,
        scope: &ScopeId,
        call: &CallContext,
    ) -> Result<Self, ErrorCode> {
        let key = policy_key(project.as_str(), target.as_str(), scope.as_str())?;
        let original = read_policy_asset(&state, &key, "policy.json", call, 65_536)?;
        let document: ConnectionPolicy = serde_json::from_value(
            w::codec::parse_json(
                &original,
                &CodecLimits {
                    max_bytes: w::UInt64Decimal("65536".into()),
                    max_depth: 24,
                    max_items: w::UInt64Decimal("1024".into()),
                },
            )
            .map_err(|_| ErrorCode::IntegrityFailed)?,
        )
        .map_err(|_| ErrorCode::IntegrityFailed)?;
        if document.project_id.0 != project.as_str()
            || document.target.registered_target_id.0 != target.as_str()
            || document.scope_id.0 != scope.as_str()
            || document.target.requested_scope.is_none()
            || document.trust_ref.is_empty()
            || document.secret_ref.is_empty()
            || document.credential_provider_id.is_empty()
            || document.certificate_authority.is_none()
                && !document
                    .address
                    .is_some_and(|address| address.is_loopback())
            || ![17, 18].contains(&(document.minimum_server_version / 10000))
            || document.dispatch_graphs.len() > 128
            || document
                .dispatch_graphs
                .iter()
                .enumerate()
                .any(|(index, graph)| {
                    w::raw_core::identity::<identity::Graph>(graph).is_err()
                        || document.dispatch_graphs[..index].contains(graph)
                })
            || document.bootstrap.as_ref().is_some_and(|grant| {
                use w::execution::{AuthorityPresence as Presence, ObservedTargetIdentity};
                w::raw_core::identity::<identity::Graph>(&grant.graph_id).is_err()
                    || w::raw_core::identity::<identity::Incarnation>(&grant.incarnation).is_err()
                    || match &document.target.expected_identity {
                        Some(ObservedTargetIdentity::Database {
                            target_incarnation,
                            authority_presence,
                            ..
                        }) => match (authority_presence, target_incarnation) {
                            (Presence::Absent, None) => false,
                            (Presence::Present, Some(own)) => own != &grant.incarnation,
                            _ => true,
                        },
                        _ => true,
                    }
            })
        {
            return Err(ErrorCode::Denied);
        }
        Ok(Self {
            state,
            key,
            original,
            document,
        })
    }

    pub fn document(&self) -> &ConnectionPolicy {
        &self.document
    }

    /// The target as it is before its history exists, for a policy that allows
    /// starting one. Such a policy may already name the history it allows, and
    /// then stays valid once that history exists.
    pub fn initial_target(&self) -> Option<w::execution::InspectionTarget> {
        self.document.bootstrap.as_ref()?;
        let mut target = self.document.target.clone();
        if let Some(w::execution::ObservedTargetIdentity::Database {
            target_incarnation,
            authority_presence,
            ..
        }) = &mut target.expected_identity
        {
            *target_incarnation = None;
            *authority_presence = w::execution::AuthorityPresence::Absent;
        }
        Some(target)
    }

    /// The authority that signs the server's certificate, unless the policy
    /// allows plaintext.
    pub fn tls_root(&self, call: &CallContext) -> Result<Option<Vec<u8>>, ErrorCode> {
        let Some(authority) = &self.document.certificate_authority else {
            return Ok(None);
        };
        let bytes = read_policy_asset(&self.state, &self.key, "ca.der", call, 65_536)?;
        if authority.digest != w::codec::sha256(&bytes)
            || authority.byte_length.0 != bytes.len().to_string()
        {
            return Err(ErrorCode::IntegrityFailed);
        }
        Ok(Some(bytes))
    }

    pub fn credential_directory(
        &self,
        call: &CallContext,
    ) -> Result<p::local::Directory, ErrorCode> {
        let context = native(call, 65_536);
        directory(&self.state, &self.key, &context)?
            .open_directory(
                RelativePath {
                    segments: vec![native_path("credentials".as_ref())],
                },
                &context,
            )
            .map_err(platform)
    }

    /// The operator's allowance for ledgers outside the registered schemas.
    /// A missing file allows none. A present file must be current, unexpired
    /// and bound to this policy's target binding and the selected graph.
    pub fn external_history(
        &self,
        graph: &w::OpaqueId,
        call: &CallContext,
    ) -> Result<Option<ExternalHistoryAllowance>, ErrorCode> {
        let Some((digest, document)) =
            self.operator_file::<ExternalHistoryPolicy>(EXTERNAL_HISTORY_POLICY, call)?
        else {
            return Ok(None);
        };
        let mut tables: Vec<_> = document
            .tables
            .iter()
            .map(|table| (&table.schema, &table.table))
            .collect();
        tables.sort();
        tables.dedup();
        if document.format_revision != 1
            || document.tables.is_empty()
            || document.tables.len() > 16
            || tables.len() != document.tables.len()
            || document.tables.iter().any(|table| {
                table.schema == "_migra"
                    || !table_name(&table.schema)
                    || !table_name(&table.table)
                    || table.columns.is_empty()
                    || table.columns.len() > 32
                    || table.columns.iter().any(|column| !table_name(column))
            })
        {
            return Err(ErrorCode::IntegrityFailed);
        }
        self.grants(
            &document.target_binding,
            &document.target_revision,
            (&document.graph_id, graph),
            &document.valid_until,
        )?;
        Ok(Some(ExternalHistoryAllowance {
            digest,
            tables: document.tables,
        }))
    }

    /// The graph that the SQL file policy beside this one serves, whether or
    /// not that policy still holds. `None` without a readable policy.
    pub fn sql_file_graph(&self, call: &CallContext) -> Option<w::OpaqueId> {
        let (_, document) = self
            .operator_file::<SqlFilePolicy>(SQL_FILE_POLICY, call)
            .ok()??;
        (document.target_binding == self.document.target.binding
            && document.target_revision == self.document.target.binding_revision)
            .then_some(document.graph_id)
    }

    /// The operator's allowance for running reviewed SQL files. A missing file
    /// allows none; the other rules are those of `external_history`.
    pub fn sql_files(
        &self,
        graph: &w::OpaqueId,
        call: &CallContext,
    ) -> Result<Option<SqlFileAllowance>, ErrorCode> {
        let Some((digest, document)) =
            self.operator_file::<SqlFilePolicy>(SQL_FILE_POLICY, call)?
        else {
            return Ok(None);
        };
        if document.format_revision != 1
            || document.ledger.schema == "_migra"
            || !table_name(&document.ledger.schema)
            || !table_name(&document.ledger.table)
        {
            return Err(ErrorCode::IntegrityFailed);
        }
        self.grants(
            &document.target_binding,
            &document.target_revision,
            (&document.graph_id, graph),
            &document.valid_until,
        )?;
        Ok(Some(SqlFileAllowance {
            digest,
            ledger: document.ledger,
            roles: document.roles,
        }))
    }

    fn operator_file<T: serde::de::DeserializeOwned>(
        &self,
        file: &str,
        call: &CallContext,
    ) -> Result<Option<(w::Digest, T)>, ErrorCode> {
        let original = match read_policy_asset(&self.state, &self.key, file, call, 65_536) {
            Ok(bytes) => bytes,
            Err(ErrorCode::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let value = w::codec::parse_json(
            &original,
            &CodecLimits {
                max_bytes: w::UInt64Decimal("65536".into()),
                max_depth: 8,
                max_items: w::UInt64Decimal("1024".into()),
            },
        )
        .map_err(|_| ErrorCode::IntegrityFailed)?;
        let canonical = w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &value)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        let document = serde_json::from_value(value).map_err(|_| ErrorCode::IntegrityFailed)?;
        Ok(Some((canonical.digest, document)))
    }

    /// Whether an operator file is unexpired and names this policy's target
    /// binding and the selected graph.
    fn grants(
        &self,
        binding: &w::ArtifactRef,
        revision: &w::Revision,
        (allowed, selected): (&w::OpaqueId, &w::OpaqueId),
        valid_until: &w::domain::Timestamp,
    ) -> Result<(), ErrorCode> {
        let expiry = StandardScalars
            .timestamp(valid_until.0.clone())
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        if binding != &self.document.target.binding
            || revision != &self.document.target.binding_revision
            || allowed != selected
            || expiry <= clock::observe().map_err(|_| ErrorCode::Unavailable)?.utc
        {
            return Err(ErrorCode::Denied);
        }
        Ok(())
    }

    fn current(&self, call: &CallContext) -> Result<(), ErrorCode> {
        let current = read_policy_asset(&self.state, &self.key, "policy.json", call, 65_536)?;
        if current != self.original {
            return Err(ErrorCode::Conflict);
        }
        Ok(())
    }
}

fn native(call: &CallContext, bytes: u64) -> PlatformContext {
    PlatformContext {
        operation_id: NativeOperationId(call.correlation_id.as_str().as_bytes().to_vec()),
        deadline_monotonic_ns: call.deadline.map(|deadline| {
            p::startup::monotonic_ns().saturating_add(
                deadline
                    .saturating_duration_since(Instant::now())
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64,
            )
        }),
        max_read_bytes: bytes,
        max_write_bytes: 0,
        max_entries: call
            .budget
            .limits
            .iter()
            .find(|(name, _)| name.as_str() == "source.path_segments")
            .map_or(16, |(_, limit)| (*limit).min(4096)),
        max_processes: 0,
    }
}

fn platform(error: p::PlatformError) -> ErrorCode {
    match error.code {
        PlatformErrorCode::Missing => ErrorCode::NotFound,
        PlatformErrorCode::PermissionDenied => ErrorCode::Denied,
        PlatformErrorCode::IdentityChanged => ErrorCode::Conflict,
        PlatformErrorCode::BudgetExceeded => ErrorCode::BudgetExceeded,
        PlatformErrorCode::Corrupt | PlatformErrorCode::InvalidPath => ErrorCode::IntegrityFailed,
        _ => ErrorCode::Unavailable,
    }
}

fn directory(
    state: &ManagedDirectory,
    key: &str,
    ctx: &PlatformContext,
) -> Result<ManagedDirectory, ErrorCode> {
    if key.len() != 64
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ErrorCode::InvalidInput);
    }
    state
        .open_private_child("connection-policies", RootMode::ExistingReadOnly, ctx)
        .map_err(platform)?
        .open_private_child(key, RootMode::ExistingReadOnly, ctx)
        .map_err(platform)
}

/// The directory of a target and scope below `connection-policies`.
pub fn policy_key(project: &str, target: &str, scope: &str) -> Result<String, ErrorCode> {
    let key = w::codec::canonical_json(
        "migra/connection-policy-path/1/jcs-rfc8785-v1",
        &serde_json::json!({"project": project, "target": target, "scope": scope}),
    )
    .map_err(|_| ErrorCode::InvalidInput)?;
    Ok(key.digest.0[7..].to_owned())
}

/// Write the files of one policy directory for its owner alone, in the given
/// order; `None` removes a file. Each file changes at once and keeps nothing of
/// what it held. Put the file that grants something last, so that an
/// interrupted write grants nothing new.
pub fn write_policy_assets(
    state: &ManagedDirectory,
    key: &str,
    files: &[(&str, Option<&[u8]>)],
    call: &CallContext,
) -> Result<(), ErrorCode> {
    let ctx = || PlatformContext {
        max_write_bytes: 65_536,
        ..native(call, 65_536)
    };
    let child = |parent: &ManagedDirectory, name: &str| {
        parent
            .open_private_child(name, RootMode::CreatePrivateIfAbsent, &ctx())
            .map_err(platform)
    };
    let directory = child(&child(state, "connection-policies")?, key)?;
    for (path, bytes) in files {
        let (nested, file) = match path.split_once('/') {
            Some((parent, file)) => (Some(child(&directory, parent)?), file),
            None => (None, *path),
        };
        let parent = nested.as_ref().unwrap_or(&directory);
        match bytes {
            Some(bytes) => parent.write_private_file(file, bytes, ctx()),
            None => parent.remove_private_file(file, &ctx()),
        }
        .map_err(platform)?;
    }
    Ok(())
}

pub fn open_policy_directory(
    state: &ManagedDirectory,
    key: &str,
    call: &CallContext,
) -> Result<ManagedDirectory, ErrorCode> {
    directory(state, key, &native(call, 0))
}

pub fn read_policy_asset(
    state: &ManagedDirectory,
    key: &str,
    file: &str,
    call: &CallContext,
    maximum: u64,
) -> Result<Vec<u8>, ErrorCode> {
    let ctx = native(call, maximum);
    let mut directory = directory(state, key, &ctx)?;
    let mut file = file;
    if let Some((parent, name)) = file.split_once('/') {
        directory = directory
            .open_private_child(parent, RootMode::ExistingReadOnly, &ctx)
            .map_err(platform)?;
        file = name;
    }
    let mut reader = directory
        .private_input(ReadOpen {
            relative: RelativePath {
                segments: vec![native_path(file.as_ref())],
            },
            expected_identity: None,
            max_bytes: maximum,
            ctx,
        })
        .map_err(platform)?;
    let mut bytes = vec![0; reader.byte_length() as usize];
    let mut filled = 0;
    while filled < bytes.len() {
        let count = reader.read_into(&mut bytes[filled..]).map_err(platform)?;
        if count == 0 {
            return Err(ErrorCode::IntegrityFailed);
        }
        filled += count;
    }
    reader.finish().map_err(platform)?;
    Ok(bytes)
}

/// An authenticated session is still required. The local project owner cannot
/// grant these actions without the separately retained, current host policy.
pub struct ConnectionAuthorization<S, E> {
    base: Arc<S>,
    policy: Arc<RegisteredConnectionPolicy>,
    target: InspectionTarget,
    provider: ArtifactRef,
    policy_ref: ArtifactRef,
    revision: Revision,
    until: Timestamp,
    call: CallContext,
    issued: Mutex<VecDeque<AuthorizationSnapshot>>,
    errors: E,
}

impl<S, E> ConnectionAuthorization<S, E> {
    pub fn new(
        base: Arc<S>,
        policy: Arc<RegisteredConnectionPolicy>,
        target: InspectionTarget,
        call: CallContext,
        errors: E,
    ) -> Result<Self, ErrorCode> {
        let named =
            w::semantic_json::inspection_target(&target).map_err(|_| ErrorCode::IntegrityFailed)?;
        if named != policy.document.target && Some(named) != policy.initial_target() {
            return Err(ErrorCode::Denied);
        }
        let provider = w::raw_core::artifact(&policy.document.secret_provider)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        let until = StandardScalars
            .timestamp(policy.document.valid_until.0.clone())
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        let value = w::codec::parse_json(
            &policy.original,
            &CodecLimits {
                max_bytes: w::UInt64Decimal("65536".into()),
                max_depth: 24,
                max_items: w::UInt64Decimal("1024".into()),
            },
        )
        .map_err(|_| ErrorCode::IntegrityFailed)?;
        let canonical = w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &value)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        let policy_ref = w::raw_core::artifact(&w::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: canonical.digest.clone(),
            byte_length: w::UInt64Decimal(canonical.bytes.len().to_string()),
        })
        .map_err(|_| ErrorCode::IntegrityFailed)?;
        let revision = StandardScalars
            .revision(canonical.digest.0)
            .map_err(|_| ErrorCode::IntegrityFailed)?;
        Ok(Self {
            base,
            policy,
            target,
            provider,
            policy_ref,
            revision,
            until,
            call,
            issued: Mutex::new(VecDeque::new()),
            errors,
        })
    }
    fn permits(
        &self,
        identity: &AuthenticatedSubject,
        scope: &AuthorizationScope,
    ) -> Vec<AuthorizationAction> {
        match scope {
            AuthorizationScope::Connection { target } if target == &self.target => {
                vec![AuthorizationAction::Observe]
            }
            AuthorizationScope::Target { binding } if self.permits_dispatch(binding) => {
                vec![
                    AuthorizationAction::Observe,
                    AuthorizationAction::Admit,
                    AuthorizationAction::Dispatch,
                    AuthorizationAction::Cancel,
                ]
            }
            AuthorizationScope::Bootstrap { binding } if self.permits_bootstrap(binding) => {
                vec![AuthorizationAction::InitializeAuthority]
            }
            AuthorizationScope::Secret {
                provider,
                purpose:
                    ExecutionSecretPurpose::Authentication {
                        issuer,
                        principal,
                        audience,
                        target,
                        allowed_actions,
                        renewable: false,
                    },
            } if provider == &self.provider
                && issuer == &identity.issuer
                && principal == &identity.principal
                && audience == &identity.audience
                && self.permits_credential(target, allowed_actions) =>
            {
                vec![
                    AuthorizationAction::ResolveSecret,
                    AuthorizationAction::DeliverSecret,
                ]
            }
            _ => vec![],
        }
    }

    fn permits_credential(&self, target: &CredentialTarget, actions: &[Name]) -> bool {
        match (target, actions) {
            (CredentialTarget::Unresolved { target }, [action]) => {
                target == &self.target
                    && (action.as_str() == "observe"
                        || action.as_str() == "initialize_authority"
                            && self.policy.document().bootstrap.is_some())
            }
            (CredentialTarget::Resolved { target }, [action]) => {
                action.as_str() == "dispatch" && self.permits_dispatch(target)
            }
            _ => false,
        }
    }

    fn permits_bootstrap(&self, binding: &BootstrapBinding) -> bool {
        let document = self.policy.document();
        let Some(grant) = &document.bootstrap else {
            return false;
        };
        let Some(ObservedTargetIdentity::Database {
            physical_target_id,
            target_incarnation: None,
            authority_presence: AuthorityPresence::Absent,
        }) = &self.target.expected_identity
        else {
            return false;
        };
        binding.target == self.target
            && &binding.observed_physical_target_id == physical_target_id
            && binding.intended_incarnation.as_str() == grant.incarnation.0
            && binding.context.project_id.as_str() == document.project_id.0
            && binding.context.scope_id.as_str() == document.scope_id.0
            && binding
                .context
                .graph_id
                .as_ref()
                .is_some_and(|graph| graph.as_str() == grant.graph_id.0)
    }

    fn permits_dispatch(&self, binding: &TargetBinding) -> bool {
        let Some(ObservedTargetIdentity::Database {
            physical_target_id,
            target_incarnation: Some(incarnation),
            authority_presence: AuthorityPresence::Present,
        }) = &self.target.expected_identity
        else {
            return false;
        };
        let policy = self.policy.document();
        let permits_graph = |id: &str| policy.dispatch_graphs.iter().any(|graph| graph.0 == id);
        let (bound_physical, bound_incarnation, project, scope) = match &binding.identity {
            BindingIdentity::DatabaseGraph { history, .. }
                if permits_graph(history.graph_id.as_str()) =>
            {
                (
                    &history.physical_target_id,
                    &history.target_incarnation,
                    &history.project_id,
                    &history.scope_id,
                )
            }
            BindingIdentity::DatabaseScope {
                physical_target_id,
                incarnation,
                project_id,
                scope_id,
                graphs,
                ..
            } if !graphs.is_empty()
                && graphs
                    .iter()
                    .all(|graph| permits_graph(graph.graph_id.as_str())) =>
            {
                (physical_target_id, incarnation, project_id, scope_id)
            }
            _ => return false,
        };
        binding.binding == self.target.binding
            && binding.binding_revision == self.target.binding_revision
            && binding.profile == self.target.profile
            && project.as_str() == policy.project_id.0
            && scope.as_str() == policy.scope_id.0
            && bound_physical == physical_target_id
            && bound_incarnation == incarnation
    }
}

impl<S: Send + Sync, E: Fn(ErrorCode, &CallContext) -> PortError + Send + Sync>
    AuthorizationEvidenceVerifier for ConnectionAuthorization<S, E>
{
    fn verify(&self, snapshot: &AuthorizationSnapshot) -> Result<(), Diagnostics> {
        let failed = |code| (self.errors)(code, &self.call).diagnostics;
        self.policy.current(&self.call).map_err(failed)?;
        let issued = self
            .issued
            .lock()
            .map_err(|_| failed(ErrorCode::Internal))?;
        if issued.iter().any(|record| record == snapshot) {
            Ok(())
        } else {
            Err(failed(ErrorCode::Denied))
        }
    }
}

impl<S: AuthorizationSource, E: Fn(ErrorCode, &CallContext) -> PortError + Send + Sync>
    AuthorizationSource for ConnectionAuthorization<S, E>
{
    fn authenticate_current<'a>(
        &'a self,
        call: &'a CallContext,
    ) -> PortFuture<'a, Result<AuthenticatedSubject, PortError>> {
        self.base.authenticate_current(call)
    }

    fn snapshot<'a>(
        &'a self,
        call: &'a CallContext,
        identity: &'a AuthenticatedSubject,
        scope: AuthorizationScope,
        actions: Vec<AuthorizationAction>,
    ) -> PortFuture<'a, Result<AuthorizationSnapshot, PortError>> {
        Box::pin(async move {
            let failure = |code| (self.errors)(code, call);
            let subject = self.base.authenticate_current(call).await?;
            if identity.issuer != subject.issuer
                || identity.actor != subject.actor
                || identity.principal != subject.principal
                || identity.audience != subject.audience
                || identity.evidence != subject.evidence
            {
                return Err(failure(ErrorCode::Denied));
            }
            self.policy.current(call).map_err(failure)?;
            let observed_at = clock::observe()
                .map_err(|_| failure(ErrorCode::Unavailable))?
                .utc;
            let stamp = ObservationStamp {
                observed_at: observed_at.clone(),
                evidence: vec![subject.evidence, self.policy_ref.clone()],
            };
            let allowed = self.permits(identity, &scope);
            let rules = (!allowed.is_empty())
                .then(|| AuthorizationRule {
                    effect: RuleEffect::Permit,
                    principal: identity.principal.clone(),
                    actions: allowed,
                    scope: scope.clone(),
                    valid_from: None,
                    valid_until: Some(self.until.clone()),
                })
                .into_iter()
                .collect();
            let snapshot = AuthorizationSnapshot {
                actor: ActorScope {
                    actor: identity.actor.clone(),
                    principal: identity.principal.clone(),
                    issuer: identity.issuer.clone(),
                    audience: identity.audience.clone(),
                    policy: self.policy_ref.clone(),
                    policy_revision: self.revision.clone(),
                },
                scope,
                actions,
                rules,
                trust: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation: CheckResult::Satisfied {
                    stamp: stamp.clone(),
                },
                revocation_revision: self.revision.clone(),
                evaluated_at: observed_at,
                source_policy: self.policy_ref.clone(),
                stamp,
            };
            let mut issued = self
                .issued
                .lock()
                .map_err(|_| failure(ErrorCode::Internal))?;
            if issued.len() == 32 {
                issued.pop_front();
            }
            issued.push_back(snapshot.clone());
            Ok(snapshot)
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::authorization::PolicyAuthorization;
    use crate::local_authorization::{LocalAuthorizationRegistration, LocalAuthorizationSource};
    use migra_app::execution::{
        AuthorizationDecision, AuthorizationPort, AuthorizationQuery, AuthorizationRecheck,
    };
    use migra_platform::NativePath;
    use std::{
        fs,
        future::Future,
        io::Write,
        os::unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, OpenOptionsExt},
        },
        path::PathBuf,
        task::{Context, Poll, Waker},
    };

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn check<T>(future: impl Future<Output = T>) -> T {
        let Poll::Ready(value) = std::pin::pin!(future)
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("local policy source suspended");
        };
        value
    }
    fn id<T>(value: &str) -> Id<T> {
        StandardScalars.identity(value.into()).unwrap()
    }
    fn error(code: ErrorCode) -> PortError {
        PortError {
            code,
            diagnostics: vec![],
            retry: Retry::Never,
            phase: Phase::Observation,
        }
    }
    fn artifact(label: &str) -> ArtifactRef {
        let fixed =
            w::codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &serde_json::json!(label))
                .unwrap();
        w::raw_core::artifact(&w::ArtifactRef {
            kind: "migra.data".into(),
            format_revision: 1,
            digest: fixed.digest,
            byte_length: w::UInt64Decimal(fixed.bytes.len().to_string()),
        })
        .unwrap()
    }
    fn directory_at(path: &std::path::Path) {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    #[test]
    fn connection_policy_fences_exact_scope_action_and_changed_owner_policy() {
        let unique = crate::clock::observe()
            .unwrap_or_else(|_| panic!("native clock"))
            .utc;
        let fixture = Fixture(std::env::temp_dir().canonicalize().unwrap().join(format!(
            "migra-connection-policy-{}-{}",
            std::process::id(),
            unique.as_str()
        )));
        let state = fixture
            .0
            .join(std::iter::repeat_n("nested", 17).collect::<PathBuf>());
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&state)
            .unwrap();
        let call = CallContext {
            correlation_id: id("connection-policy-test"),
            deadline: None,
            budget: ResourceBudget {
                limits: [(
                    StandardScalars.name("source.path_segments".into()).unwrap(),
                    32,
                )]
                .into(),
            },
        };
        let root = p::unix::Directory::open(p::RootOpen {
            path: NativePath::Unix {
                bytes: state.as_os_str().as_bytes().to_vec(),
            },
            mode: RootMode::ExistingReadWrite,
            ctx: native(&call, 65_536),
        })
        .unwrap_or_else(|_| panic!("fixture directory"));
        let root = Arc::new(
            ManagedDirectory::admit(root, &native(&call, 65_536))
                .unwrap_or_else(|_| panic!("fixture owner")),
        );
        let target = InspectionTarget {
            registered_target_id: id("target"),
            binding: artifact("binding"),
            binding_revision: StandardScalars.revision("binding-1".into()).unwrap(),
            profile: RuntimeProfileRef {
                adapter_id: id("migra.postgres"),
                descriptor: artifact("descriptor"),
                profile_id: id("profile"),
                runtime_manifest: artifact("runtime"),
            },
            expected_identity: Some(ObservedTargetIdentity::Database {
                physical_target_id: id("physical"),
                target_incarnation: Some(id("incarnation")),
                authority_presence: AuthorityPresence::Present,
            }),
            requested_scope: Some(artifact("scope")),
        };
        let project = id("project");
        let name = w::codec::canonical_json(
            "migra/connection-policy-path/1/jcs-rfc8785-v1",
            &serde_json::json!({"project":"project","target":"target","scope":"fixture-scope"}),
        )
        .unwrap()
        .digest
        .0;
        let policies = state.join("connection-policies");
        let directory = policies.join(&name[7..]);
        directory_at(&policies);
        directory_at(&directory);
        let path = directory.join("policy.json");
        let original = serde_json::json!({
            "project_id":"project",
            "scope_id":"fixture-scope",
            "target":w::semantic_json::inspection_target(&target).unwrap(),
            "address":"127.0.0.1",
            "certificate_authority":{"digest":w::codec::sha256(b"ca"),"byte_length":"2"},
            "trust_ref":"ca", "secret_ref":"password", "credential_provider_id":"local",
            "secret_provider":w::semantic_json::artifact_ref(&artifact("provider")).unwrap(),
            "minimum_server_version":180000,
            "valid_until":"2099-01-01T00:00:00Z",
            "dispatch_graphs":["dispatch-allowed"],
        });
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(&serde_json::to_vec(&original).unwrap())
            .unwrap();
        let registered = RegisteredConnectionPolicy::load(
            root.clone(),
            &project,
            &target.registered_target_id,
            &id("fixture-scope"),
            &call,
        )
        .unwrap_or_else(|_| panic!("retained policy"));
        // Plaintext needs a loopback address, and TLS can do without one.
        for (address, authority, admitted) in [
            (Some("127.0.0.1"), false, true),
            (Some("::1"), false, true),
            (Some("10.0.0.5"), false, false),
            (None, false, false),
            (Some("10.0.0.5"), true, true),
            (None, true, true),
        ] {
            let mut changed = original.clone();
            changed["address"] = serde_json::json!(address);
            if !authority {
                changed
                    .as_object_mut()
                    .unwrap()
                    .remove("certificate_authority");
            }
            fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
            let loaded = RegisteredConnectionPolicy::load(
                root.clone(),
                &project,
                &target.registered_target_id,
                &id("fixture-scope"),
                &call,
            );
            assert_eq!(
                loaded.map(|_| ()).err(),
                (!admitted).then_some(ErrorCode::Denied),
                "{address:?} with authority {authority}"
            );
        }
        // A grant to start a history names the history the target expects, or
        // the target expects none.
        for (incarnation, granted, admitted) in [
            (Some("incarnation"), "incarnation", true),
            (None, "incarnation", true),
            (Some("incarnation"), "other", false),
        ] {
            let mut changed = original.clone();
            let expected = &mut changed["target"]["expected_identity"];
            if incarnation.is_none() {
                expected["authority_presence"] = serde_json::json!("absent");
                expected
                    .as_object_mut()
                    .unwrap()
                    .remove("target_incarnation");
            }
            changed["bootstrap"] =
                serde_json::json!({"graph_id":"dispatch-allowed","incarnation":granted});
            fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
            let loaded = RegisteredConnectionPolicy::load(
                root.clone(),
                &project,
                &target.registered_target_id,
                &id("fixture-scope"),
                &call,
            );
            assert_eq!(
                loaded.as_ref().map(|_| ()).err(),
                (!admitted).then_some(&ErrorCode::Denied),
                "{incarnation:?} with a grant for {granted}"
            );
            if let Ok(policy) = loaded {
                let initial = policy.initial_target().unwrap().expected_identity;
                assert!(matches!(
                    initial,
                    Some(w::execution::ObservedTargetIdentity::Database {
                        target_incarnation: None,
                        authority_presence: w::execution::AuthorityPresence::Absent,
                        ..
                    })
                ));
            }
        }
        assert!(registered.initial_target().is_none());
        fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
        let graph = w::OpaqueId("dispatch-allowed".into());
        assert_eq!(registered.external_history(&graph, &call), Ok(None));
        let allowance = |until: &str, revision: &str| {
            let history = directory.join(EXTERNAL_HISTORY_POLICY);
            let _ = fs::remove_file(&history);
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&history)
                .unwrap()
                .write_all(
                    &serde_json::to_vec(&serde_json::json!({
                        "format_revision": 1,
                        "target_binding": original["target"]["binding"],
                        "target_revision": revision,
                        "graph_id": "dispatch-allowed",
                        "valid_until": until,
                        "tables": [{"schema":"ops","table":"history","columns":["id","name"]}],
                    }))
                    .unwrap(),
                )
                .unwrap();
        };
        allowance("2099-01-01T00:00:00Z", "binding-1");
        let allowed = registered
            .external_history(&graph, &call)
            .unwrap_or_else(|_| panic!("current allowance"))
            .unwrap();
        assert_eq!(
            allowed.tables,
            [AllowedLedgerTable {
                schema: "ops".into(),
                table: "history".into(),
                columns: vec!["id".into(), "name".into()],
            }]
        );
        assert_eq!(
            registered.external_history(&w::OpaqueId("other".into()), &call),
            Err(ErrorCode::Denied)
        );
        allowance("2000-01-01T00:00:00Z", "binding-1");
        assert_eq!(
            registered.external_history(&graph, &call),
            Err(ErrorCode::Denied)
        );
        allowance("2099-01-01T00:00:00Z", "binding-2");
        assert_eq!(
            registered.external_history(&graph, &call),
            Err(ErrorCode::Denied)
        );
        fs::remove_file(directory.join(EXTERNAL_HISTORY_POLICY)).unwrap();
        assert_eq!(registered.sql_files(&graph, &call), Ok(None));
        let allow_files = |until: &str, schema: &str, roles: Option<bool>| {
            let files = directory.join(SQL_FILE_POLICY);
            let _ = fs::remove_file(&files);
            let mut document = serde_json::json!({
                "format_revision": 1,
                "target_binding": original["target"]["binding"],
                "target_revision": "binding-1",
                "graph_id": "dispatch-allowed",
                "valid_until": until,
                "ledger": {"schema":schema,"table":"schema_version"},
            });
            if let Some(roles) = roles {
                document["roles"] = roles.into();
            }
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&files)
                .unwrap()
                .write_all(&serde_json::to_vec(&document).unwrap())
                .unwrap();
            document
        };
        // Files may change roles only where the policy says so.
        for (given, roles) in [(None, false), (Some(false), false), (Some(true), true)] {
            let document = allow_files("2099-01-01T00:00:00Z", "ops", given);
            let allowed = registered.sql_files(&graph, &call);
            assert_eq!(allowed.unwrap().unwrap().roles, roles);
            // A permission that is not given leaves the file as it always was.
            let policy: SqlFilePolicy = serde_json::from_value(document).unwrap();
            let written = serde_json::to_value(&policy).unwrap();
            assert_eq!(written.get("roles").is_some(), roles);
        }
        allow_files("2099-01-01T00:00:00Z", "ops", None);
        let allowed = registered
            .sql_files(&graph, &call)
            .unwrap_or_else(|_| panic!("current allowance"))
            .unwrap();
        assert_eq!(
            allowed.ledger,
            SqlFileLedger {
                schema: "ops".into(),
                table: "schema_version".into()
            }
        );
        // Reading another tool's ledger is a separate allowance.
        assert_eq!(registered.external_history(&graph, &call), Ok(None));
        assert_eq!(
            registered.sql_files(&w::OpaqueId("other".into()), &call),
            Err(ErrorCode::Denied)
        );
        allow_files("2000-01-01T00:00:00Z", "ops", None);
        assert_eq!(registered.sql_files(&graph, &call), Err(ErrorCode::Denied));
        allow_files("2099-01-01T00:00:00Z", "_migra", None);
        assert_eq!(
            registered.sql_files(&graph, &call),
            Err(ErrorCode::IntegrityFailed)
        );
        fs::remove_file(directory.join(SQL_FILE_POLICY)).unwrap();
        let base = LocalAuthorizationSource::new(
            LocalAuthorizationRegistration {
                scope: AuthorizationScope::Project {
                    project_id: project,
                },
                root,
                management: vec![],
                max_observations: 8,
                max_path_segments: 32,
            },
            call.clone(),
            |_, _: &CallContext| error(ErrorCode::Denied),
        )
        .unwrap_or_else(|_| panic!("local identity"));
        let authority = PolicyAuthorization::new(
            Arc::new(
                ConnectionAuthorization::new(
                    Arc::new(base),
                    Arc::new(registered),
                    target.clone(),
                    call.clone(),
                    |code, _: &CallContext| error(code),
                )
                .unwrap(),
            ),
            AuthorizationLimits {
                max_actions: 4,
                max_rules: 2,
                max_evidence: 4,
            },
            |fault: crate::authorization::AuthorizationFault, _: &CallContext| error(fault.code),
        );
        let identity = check(authority.authenticate_current(&call))
            .unwrap_or_else(|_| panic!("local identity"));
        let scope = AuthorizationScope::Connection {
            target: target.clone(),
        };
        let authorize = |scope, action| {
            check(authority.authorize(AuthorizationQuery {
                ctx: &call,
                identity: &identity,
                scope,
                actions: vec![action],
            }))
            .unwrap_or_else(|_| panic!("policy observation"))
        };
        let AuthorizationDecision::Allowed { handle, .. } =
            authorize(scope.clone(), AuthorizationAction::Observe)
        else {
            panic!("exact connection did not receive its observation grant")
        };
        assert!(matches!(
            authorize(scope.clone(), AuthorizationAction::Dispatch),
            AuthorizationDecision::Denied { .. }
        ));
        let history = HistoryKey {
            physical_target_id: id("physical"),
            target_incarnation: id("incarnation"),
            project_id: id("project"),
            scope_id: id("fixture-scope"),
            graph_id: id("dispatch-allowed"),
        };
        let identity = |history| BindingIdentity::DatabaseGraph {
            history,
            scope_revision: StandardScalars.revision("scope-1".into()).unwrap(),
            graph_revision: StandardScalars.revision("graph-1".into()).unwrap(),
        };
        let mut binding = TargetBinding {
            binding: target.binding.clone(),
            binding_revision: target.binding_revision.clone(),
            profile: target.profile.clone(),
            resource_name: StandardScalars.name("database".into()).unwrap(),
            identity: identity(history.clone()),
        };
        assert!(matches!(
            authorize(
                AuthorizationScope::Target {
                    binding: binding.clone()
                },
                AuthorizationAction::Dispatch
            ),
            AuthorizationDecision::Allowed { .. }
        ));
        binding.identity = identity(HistoryKey {
            scope_id: id("other-scope"),
            ..history.clone()
        });
        assert!(matches!(
            authorize(
                AuthorizationScope::Target {
                    binding: binding.clone()
                },
                AuthorizationAction::Dispatch
            ),
            AuthorizationDecision::Denied { .. }
        ));
        binding.identity = identity(HistoryKey {
            graph_id: id("observation-only"),
            ..history
        });
        assert!(matches!(
            authorize(
                AuthorizationScope::Target { binding },
                AuthorizationAction::Dispatch
            ),
            AuthorizationDecision::Denied { .. }
        ));
        let mut stale = target;
        stale.binding_revision = StandardScalars.revision("binding-2".into()).unwrap();
        assert!(matches!(
            authorize(
                AuthorizationScope::Connection { target: stale },
                AuthorizationAction::Observe
            ),
            AuthorizationDecision::Denied { .. }
        ));
        fs::write(path, b"{}").unwrap();
        assert!(matches!(check(authority.revalidate(AuthorizationRecheck {
            ctx: &call, handle: &handle, scope, actions: vec![AuthorizationAction::Observe],
        })), Err(error) if error.code == ErrorCode::Conflict));
    }
}
