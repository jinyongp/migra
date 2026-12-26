//! Composition of the SQLite and D1 transports with the application batch port.
use crate::{initialization_command::Publications, plan_selection::RegisteredSelection};
use migra_app::{
    execution::*,
    foundation::{CallContext, PortError, PortFuture, UseCaseContext},
};
use migra_contracts::{self as w, OpaqueId, domain as d, execution as x};
use migra_core::{self as c, ErrorCode, ScalarSemantics, StandardScalars};
use migra_host::{
    authorization::AuthorizationSource, connection_policy::read_policy_asset,
    local_roots::RegisteredLocalRoots,
};
use migra_platform::{
    RootMode, RootOpen,
    local::{
        Directory,
        catalog::{ManagedDirectory, SqliteTargetFile},
    },
    paths::native_path,
};
use migra_sqlite_schema::{
    Failure, Object, Operation, SchemaOperation, Statement, Transport, catalog,
    journal::{self, Head, Owner, Revisions},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    path::{Component, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

mod adapter;
pub(crate) mod authorize;
mod credentials;
pub(crate) mod evidence;
pub(crate) mod external_file;
pub(crate) mod plan;
pub(crate) mod profile;
pub(crate) mod read;
pub(crate) mod run;

use crate::execution_profile::Provider;
use credentials::Access;

pub(crate) const OBSERVATION: &str = "migra.sqlite_plan_observation";
const MEANING: &str = crate::plan_publication::MEANING;
const UNIT: &str = "migra/unit_template/1/jcs-rfc8785-v1";

pub(crate) fn builtin(profile: &d::FixedRuntimeProfileRef) -> bool {
    crate::execution_profile::builtin(profile).is_some()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    format_revision: u32,
    profile: d::FixedRuntimeProfileRef,
    target_binding: w::ArtifactRef,
    target_revision: w::Revision,
    graph_id: OpaqueId,
    incarnation: OpaqueId,
    valid_until: String,
    initialize: bool,
    write: bool,
    endpoint: Endpoint,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Endpoint {
    Sqlite {
        root: PathBuf,
        file: migra_platform::NativeObjectKey,
    },
    D1 {
        database: migra_adapter_d1::Database,
        provider: String,
        reference: String,
    },
}

struct Prepared {
    backend: Backend,
    state: Arc<ManagedDirectory>,
    key: String,
    registered_target: c::RegisteredTargetId,
    credential_scope: c::ArtifactRef,
    policy: Policy,
    reference: w::ArtifactRef,
    owner: Owner,
    /// The authority recorded another identity than its SQLite file has now.
    relocated: bool,
    issuer: HandleIssuer,
    publications: Publications,
}

enum Backend {
    Sqlite(Arc<dyn Transport>),
    D1(Arc<dyn AuthorizationSource>),
}

struct Connection<'a> {
    prepared: &'a Prepared,
    call: &'a CallContext,
    auth: &'a AuthHandle,
    actor: &'a ActorScope,
    access: Access,
    d1: Option<(credentials::D1Scope, CredentialLease<'a>)>,
}

struct Permit {
    actor: ActorScope,
    invocation: c::InvocationId,
}

fn error(publications: &Publications, code: ErrorCode) -> PortError {
    publications.error(code, "atomic.target")
}

fn conflict(publications: &Publications, reason: &'static str) -> PortError {
    publications.error(ErrorCode::Conflict, reason)
}

fn corrupt(publications: &Publications) -> PortError {
    error(publications, ErrorCode::IntegrityFailed)
}

fn fault(publications: &Publications, failure: Failure) -> PortError {
    let (code, reason) = match failure {
        Failure::Denied => (ErrorCode::Denied, "atomic.target"),
        Failure::Limit => (ErrorCode::BudgetExceeded, "atomic.target"),
        // The batch carries guards on the state it was built for.
        Failure::RolledBack => (ErrorCode::Conflict, "apply.guard-precondition"),
        Failure::InvalidResult => (ErrorCode::IntegrityFailed, "atomic.target"),
        Failure::Busy => (ErrorCode::Unavailable, "connection.database-busy"),
        Failure::SignIn => (ErrorCode::Unavailable, "connection.sign-in"),
        Failure::BeforeDispatch | Failure::Indeterminate => {
            (ErrorCode::Unavailable, "connection.database")
        }
    };
    publications.error(code, reason)
}

/// The registered SQLite file below the directory that its owner approved.
fn open_sqlite(
    root: &std::path::Path,
    registered: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<SqliteTargetFile, PortError> {
    let denied = || error(publications, ErrorCode::Denied);
    let ctx = crate::local_initialization::native(call);
    let path = std::path::Path::new(registered);
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(denied)?;
    let parents: Vec<_> = path
        .parent()
        .map(|path| path.components())
        .into_iter()
        .flatten()
        .map(|component| {
            if let Component::Normal(part) = component {
                Ok(native_path(part))
            } else {
                Err(denied())
            }
        })
        .collect::<Result<_, _>>()?;
    let unopened = |cause: migra_platform::PlatformError| {
        publications.error(
            crate::local_errors::native(&cause.code),
            "connection.database",
        )
    };
    let directory = Directory::open(RootOpen {
        path: native_path(root.as_os_str()),
        mode: RootMode::ExistingReadWrite,
        ctx: crate::local_initialization::native(call),
    })
    .map_err(unopened)?;
    let mut directory = ManagedDirectory::admit(directory, &ctx).map_err(unopened)?;
    if !parents.is_empty() {
        let child = directory
            .open_directory(migra_platform::RelativePath { segments: parents }, &ctx)
            .map_err(unopened)?;
        directory = ManagedDirectory::admit(child, &ctx).map_err(unopened)?;
    }
    Arc::new(directory)
        .sqlite_target(name, &ctx)
        .map_err(unopened)
}

/// What tells one SQLite file from another on this host.
fn sqlite_identity(
    roots: &RegisteredLocalRoots,
    opened: &SqliteTargetFile,
) -> Option<serde_json::Value> {
    #[cfg(windows)]
    let created = opened.creation_time;
    #[cfg(unix)]
    let created = 0u64;
    let file = w::codec::sha256(&serde_json::to_vec(opened.identity()).ok()?);
    Some(json!({"host":roots.host_id().as_str(),"file":file,"created":created.to_string()}))
}

fn d1_identity(database: &migra_adapter_d1::Database) -> serde_json::Value {
    json!({"account":database.account_id,"database":database.database_id})
}

fn physical(adapter: &str, identity: &serde_json::Value) -> Option<String> {
    let digest =
        w::codec::canonical_json("migra/sqlite-target-identity/1/jcs-rfc8785-v1", identity)
            .ok()?
            .digest;
    Some(format!("{adapter}:{}", &digest.0[7..]))
}

/// The identity that the authority in an SQLite file recorded, if it is the one
/// of `owner`. The identity of the file itself changes when it is moved or
/// restored, or when another Migra home uses it. Its history stays the same.
fn recorded_physical(
    sqlite: &dyn migra_sqlite_schema::Transport,
    owner: &Owner,
) -> Result<Option<String>, Failure> {
    let read = |statement| sqlite.query(&[statement], false, Duration::from_secs(3));
    let present = read(Statement::sql(
        "SELECT name FROM main.sqlite_schema WHERE type = 'table' AND name = '_migra_head'",
    ))?;
    if present.iter().all(Vec::is_empty) {
        return Ok(None);
    }
    let rows = read(journal::head())?.pop().unwrap_or_default();
    let recorded = (journal::decode::<Head>(rows)?.pop())
        .and_then(|head| serde_json::from_str::<Owner>(&head.owner).ok());
    Ok(recorded.and_then(|recorded| {
        let same = Owner {
            physical: recorded.physical.clone(),
            ..owner.clone()
        };
        (recorded == same).then_some(recorded.physical)
    }))
}

fn policy_key(
    project: &c::ProjectId,
    registration: &RegisteredSelection,
) -> Result<String, ErrorCode> {
    let selected = &registration.selected;
    migra_host::connection_policy::policy_key(
        project.as_str(),
        &selected.target.0,
        &selected.scope.0,
    )
}

fn policy_reference(bytes: &[u8]) -> Result<w::ArtifactRef, w::codec::CodecFailure> {
    // Native file IDs can contain integers wider than the public JSON range.
    // Pin the exact private file while keeping its contents out of artifacts.
    let value = w::codec::canonical_json(
        "migra/data/1/jcs-rfc8785-v1",
        &json!({"kind":"sqlite_host_policy","file_digest":w::codec::sha256(bytes)}),
    )?;
    Ok(w::ArtifactRef {
        kind: "migra.data".into(),
        format_revision: 1,
        digest: value.digest,
        byte_length: w::UInt64Decimal(value.bytes.len().to_string()),
    })
}

fn check_policy(
    state: &ManagedDirectory,
    key: &str,
    expected: &w::ArtifactRef,
    call: &CallContext,
    publications: &Publications,
) -> Result<(), PortError> {
    let bytes = read_policy_asset(state, key, "atomic-policy.json", call, 65_536)
        .map_err(|code| error(publications, code))?;
    if policy_reference(&bytes).map_err(|_| corrupt(publications))? != *expected {
        return Err(error(publications, ErrorCode::Denied));
    }
    Ok(())
}

impl Prepared {
    fn user_objects<'a>(&self, objects: &'a [Object]) -> impl Iterator<Item = &'a Object> {
        journal::user_objects(objects, self.is_d1())
    }

    fn is_d1(&self) -> bool {
        matches!(self.policy.endpoint, Endpoint::D1 { .. })
    }

    fn load(
        roots: &RegisteredLocalRoots,
        project: &c::ProjectId,
        registration: &RegisteredSelection,
        identity_source: Arc<dyn AuthorizationSource>,
        call: &CallContext,
        publications: &Publications,
    ) -> Result<Self, PortError> {
        use w::documents::{ConnectionEndpoint, CredentialReference, SourceSelector};
        let invalid = || corrupt(publications);
        let denied = || error(publications, ErrorCode::Denied);
        let state = Arc::clone(roots.state());
        let key = policy_key(project, registration).map_err(|_| invalid())?;
        let source = read_policy_asset(&state, &key, "atomic-policy.json", call, 65_536)
            .map_err(|code| error(publications, code))?;
        let reference = policy_reference(&source).map_err(|_| invalid())?;
        let policy: Policy = serde_json::from_slice(&source).map_err(|_| invalid())?;
        let SourceSelector::Registered(scope) = &registration.declaration.selector else {
            return Err(denied());
        };
        let crate::execution_profile::Route::Atomic(Some(entry)) =
            crate::execution_profile::route(&registration.connection)
        else {
            return Err(denied());
        };
        let adapter = entry.adapter_id;
        if policy.format_revision != 1
            || policy.profile.adapter_id.0 != adapter
            || policy.profile.profile_id.0 != entry.profile_id
            || policy.target_binding != registration.target.payload
            || policy.target_revision != registration.target.revision
            || policy.graph_id != registration.selected.graph
            || scope.selector_type.0 != migra_sqlite_schema::SCOPE
            || scope.version != 1
            || !scope.payload.bindings.is_empty()
            || w::raw_core::identity::<c::identity::Incarnation>(&policy.incarnation).is_err()
            || !valid_until(&policy.valid_until)
        {
            return Err(denied());
        }
        let (identity, backend) = match (
            &policy.endpoint,
            &registration.connection.endpoint,
            &registration.connection.credential,
        ) {
            (
                Endpoint::Sqlite { root, file },
                ConnectionEndpoint::LocalDatabase { path, profile_ref },
                CredentialReference::None,
            ) if entry.provider == Provider::Sqlite && profile_ref.0 == entry.profile_id => {
                let opened = open_sqlite(root, &path.0, call, publications)?;
                if opened.identity() != file {
                    return Err(conflict(publications, "target.identity-mismatch"));
                }
                (
                    sqlite_identity(roots, &opened).ok_or_else(invalid)?,
                    Backend::Sqlite(Arc::new(migra_adapter_sqlite::Sqlite(opened))),
                )
            }
            (
                Endpoint::D1 {
                    database,
                    provider,
                    reference,
                },
                ConnectionEndpoint::Registered {
                    profile_ref,
                    payload,
                },
                CredentialReference::Provider {
                    provider: requested,
                    reference: requested_ref,
                },
            ) if entry.provider == Provider::D1
                && profile_ref.0 == entry.profile_id
                && provider == &requested.0
                && reference == &requested_ref.0
                && payload.bindings.is_empty()
                && database.valid() =>
            {
                let name = &payload.file.0;
                if name != "d1.json" {
                    return Err(denied());
                }
                let bytes = read_policy_asset(&state, &key, name, call, 1024)
                    .map_err(|code| error(publications, code))?;
                let endpoint: migra_adapter_d1::Database =
                    serde_json::from_slice(&bytes).map_err(|_| invalid())?;
                if &endpoint != database {
                    return Err(denied());
                }
                (d1_identity(database), Backend::D1(identity_source))
            }
            _ => return Err(denied()),
        };
        let mut owner = Owner {
            physical: physical(adapter, &identity).ok_or_else(invalid)?,
            incarnation: policy.incarnation.0.clone(),
            project: project.as_str().into(),
            scope: registration.selected.scope.0.clone(),
            graph: policy.graph_id.0.clone(),
        };
        let mut relocated = false;
        if let Backend::Sqlite(sqlite) = &backend
            && let Some(physical) = recorded_physical(sqlite.as_ref(), &owner)
                .map_err(|failure| fault(publications, failure))?
        {
            relocated = physical != owner.physical;
            owner.physical = physical;
        }
        Ok(Self {
            backend,
            state,
            key,
            registered_target: w::raw_core::identity(&registration.selected.target)
                .map_err(|_| invalid())?,
            credential_scope: adapter::reference("migra.data", scope)
                .and_then(|reference| w::raw_core::artifact(&reference).ok())
                .ok_or_else(invalid)?,
            policy,
            reference,
            owner,
            relocated,
            issuer: HandleIssuer::create(),
            publications: publications.clone(),
        })
    }

    fn issue(&self, context: &UseCaseContext) -> AuthHandle {
        self.issuer.issue_authorization(Permit {
            actor: context.actor.clone(),
            invocation: context.call.correlation_id.clone(),
        })
    }

    fn authorize(
        &self,
        call: &CallContext,
        auth: &AuthHandle,
        actor: &ActorScope,
        write: bool,
    ) -> Result<(), PortError> {
        let denied = || error(&self.publications, ErrorCode::Denied);
        let permit = self
            .issuer
            .authorization_payload::<Permit>(auth)
            .ok_or_else(denied)?;
        if permit.actor != *actor
            || permit.invocation != call.correlation_id
            || !valid_until(&self.policy.valid_until)
            || write && !self.policy.write
        {
            return Err(denied());
        }
        check_policy(
            &self.state,
            &self.key,
            &self.reference,
            call,
            &self.publications,
        )
    }

    fn validate_target(&self, target: &TargetBinding) -> Result<(), PortError> {
        self.validate_history_target(target)?;
        let invalid = || corrupt(&self.publications);
        if target.binding
            != w::raw_core::artifact(&self.policy.target_binding).map_err(|_| invalid())?
            || target.binding_revision
                != w::raw_core::revision(&self.policy.target_revision).map_err(|_| invalid())?
        {
            return Err(conflict(&self.publications, "target.registration-changed"));
        }
        Ok(())
    }

    fn validate_history_target(&self, target: &TargetBinding) -> Result<(), PortError> {
        let invalid = || corrupt(&self.publications);
        let c::BindingIdentity::DatabaseGraph { history, .. } = &target.identity else {
            return Err(invalid());
        };
        if self.owner != owner_from(history)
            || target.profile
                != w::raw_core::runtime_profile(&self.policy.profile).map_err(|_| invalid())?
        {
            return Err(conflict(&self.publications, "target.registration-changed"));
        }
        Ok(())
    }

    fn connect<'a>(
        &'a self,
        call: AtomicCall<'a>,
        target: CredentialTarget,
        access: Access,
    ) -> Result<Connection<'a>, PortError> {
        self.authorize(call.ctx, call.auth, call.actor, access.writes())?;
        let denied = || error(&self.publications, ErrorCode::Denied);
        let d1 = match (&self.backend, call.credential) {
            (Backend::Sqlite(_), None) => None,
            (Backend::D1(_), Some(credential)) => {
                let scope = self.d1_scope(call.actor, target, access)?;
                let metadata = credential.lease.metadata();
                if metadata.provider != scope.provider
                    || metadata.purpose != scope.purpose
                    || metadata.delegable
                    || metadata.recoverable
                {
                    return Err(denied());
                }
                Some((scope, credential))
            }
            _ => return Err(denied()),
        };
        Ok(Connection {
            prepared: self,
            call: call.ctx,
            auth: call.auth,
            actor: call.actor,
            access,
            d1,
        })
    }

    async fn observe_snapshot(
        &self,
        context: &UseCaseContext,
        auth: &AuthHandle,
        target: CredentialTarget,
        operation: Option<&Operation>,
    ) -> Result<Snapshot, PortError> {
        let mut credential = self
            .credentials(context, auth, target.clone(), Access::Observe)
            .await?;
        self.connect(
            call(context, auth, credential.take()),
            target,
            Access::Observe,
        )?
        .snapshot(operation)
        .await
    }

    /// Schema evidence of the whole database, for profiles that adopt.
    async fn observe_catalog(
        &self,
        context: &UseCaseContext,
        auth: &AuthHandle,
        target: CredentialTarget,
    ) -> Result<catalog::Catalog, PortError> {
        let mut credential = self
            .credentials(context, auth, target.clone(), Access::Observe)
            .await?;
        self.connect(
            call(context, auth, credential.take()),
            target,
            Access::Observe,
        )?
        .catalog()
        .await
    }

    /// External history ledgers in `main`, each read in two batches: its
    /// definition, then its rows in key order. A refusal stays per ledger.
    async fn observe_ledgers(
        &self,
        context: &UseCaseContext,
        auth: &AuthHandle,
        target: CredentialTarget,
        specs: &[migra_sqlite_schema::ledger::Spec],
    ) -> Result<
        Vec<Result<migra_sqlite_schema::ledger::Observed, migra_sqlite_schema::ledger::Refusal>>,
        PortError,
    > {
        use migra_sqlite_schema::ledger;
        let mut credential = self
            .credentials(context, auth, target.clone(), Access::Observe)
            .await?;
        let mut connection = self.connect(
            call(context, auth, credential.take()),
            target,
            Access::Observe,
        )?;
        let mut out = Vec::with_capacity(specs.len());
        for spec in specs {
            let result = connection
                .query(ledger::definition(spec), false)
                .await
                .map_err(|f| self.fault(f))?;
            let definition = match ledger::admit(spec, result) {
                Ok(definition) => definition,
                Err(refusal) => {
                    out.push(Err(refusal));
                    continue;
                }
            };
            let sequence = spec.sequence && ledger::autoincrement(&definition);
            let mut batch = vec![ledger::rows(spec)];
            if sequence {
                batch.push(ledger::sequence(&definition.table));
            }
            let mut rows = connection
                .query(batch, false)
                .await
                .map_err(|f| self.fault(f))?;
            let seq = if sequence {
                let seq = rows.pop().ok_or_else(|| corrupt(&self.publications))?;
                Some(ledger::read_sequence(seq))
            } else {
                None
            };
            let rows = rows.pop().ok_or_else(|| corrupt(&self.publications))?;
            out.push(
                ledger::read(spec, definition, rows).and_then(|mut observed| {
                    observed.sequence = seq.transpose()?;
                    Ok(observed)
                }),
            );
        }
        Ok(out)
    }

    fn adopts(&self) -> bool {
        crate::execution_profile::builtin(&self.policy.profile)
            .is_some_and(|entry| entry.adoption().observe)
    }

    fn catalog_fault(&self, failure: catalog::CatalogFailure) -> PortError {
        match failure {
            catalog::CatalogFailure::Truncated => self
                .publications
                .error(ErrorCode::BudgetExceeded, "adoption.schema-coverage"),
            catalog::CatalogFailure::Changed => self
                .publications
                .error(ErrorCode::Conflict, "adoption.schema-drift"),
            catalog::CatalogFailure::Invalid => corrupt(&self.publications),
        }
    }

    /// The schema guard of an adoption, refused with its source before any
    /// write when one statement cannot carry it. The transport still checks
    /// the whole request before sending it.
    fn schema_guard(
        &self,
        objects: &[catalog::Entry],
        ledgers: &[String],
    ) -> Result<(String, Vec<String>), PortError> {
        self.guard(
            "adoption.schema-guard-limit",
            catalog::business_unchanged(objects, ledgers, self.is_d1()),
        )
    }

    /// The guards of one fixed ledger: its own objects, then its rows. Each
    /// is refused like [`Self::schema_guard`] when one statement cannot carry it.
    fn ledger_guards(
        &self,
        ledger: &adapter::FixedLedger,
    ) -> Result<[(String, Vec<String>); 2], PortError> {
        let label = "adoption.ledger-guard-limit";
        Ok([
            self.guard(
                label,
                catalog::ledger_unchanged(&ledger.objects, &ledger.spec.table, self.is_d1()),
            )?,
            self.guard(
                label,
                migra_sqlite_schema::ledger::unchanged(&ledger.spec, &ledger.rows),
            )?,
        ])
    }

    fn guard(
        &self,
        label: &'static str,
        built: Result<(String, Vec<String>), Failure>,
    ) -> Result<(String, Vec<String>), PortError> {
        let limit = || self.publications.error(ErrorCode::BudgetExceeded, label);
        let (condition, params) = built.map_err(|failure| match failure {
            Failure::Limit => limit(),
            failure => self.fault(failure),
        })?;
        let statement = Statement::new(condition, params);
        let size = serde_json::to_vec(&statement).map_or(usize::MAX, |bytes| bytes.len());
        if !statement.within_limits() || size > migra_sqlite_schema::MAX_REQUEST_BYTES {
            return Err(limit());
        }
        Ok((statement.sql, statement.params))
    }

    fn fault(&self, failure: Failure) -> PortError {
        fault(&self.publications, failure)
    }

    fn head(&self, rows: Option<Vec<migra_sqlite_schema::Row>>) -> Option<Head> {
        let [head]: [Head; 1] = journal::decode(rows?).ok()?.try_into().ok()?;
        let owner: Owner = serde_json::from_str(&head.owner).ok()?;
        head.revisions()?;
        (owner == self.owner).then_some(head)
    }
}

impl Connection<'_> {
    async fn query(
        &mut self,
        batch: Vec<Statement>,
        write: bool,
    ) -> Result<migra_sqlite_schema::BatchResult, Failure> {
        if write && !self.access.writes() {
            return Err(Failure::Denied);
        }
        self.prepared
            .authorize(self.call, self.auth, self.actor, write)
            .map_err(before_transport)?;
        #[cfg(all(feature = "atomic-test-fixtures", debug_assertions))]
        if write
            && std::env::var("MIGRA_ATOMIC_FIXTURE_FAULT").as_deref() == Ok("wait-credential")
            && effect_batch(&batch)
        {
            tokio::task::spawn_blocking(fixture_gate)
                .await
                .map_err(|_| Failure::BeforeDispatch)?
                .map_err(|_| Failure::BeforeDispatch)?;
        }
        let driver: Arc<dyn Transport> = match (
            &self.prepared.backend,
            &mut self.d1,
            &self.prepared.policy.endpoint,
        ) {
            (Backend::Sqlite(driver), None, _) => Arc::clone(driver),
            (Backend::D1(_), Some((scope, credential)), Endpoint::D1 { database, .. }) => Arc::new(
                migra_adapter_d1::D1::from_lease(
                    database,
                    credential,
                    self.call,
                    scope.recipient(),
                    scope.purpose.clone(),
                    || error(&self.prepared.publications, ErrorCode::Denied),
                )
                .await
                .map_err(before_transport)?,
            ),
            _ => return Err(Failure::Denied),
        };
        let deadline = self
            .call
            .deadline
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(25));
        #[cfg(all(feature = "atomic-test-fixtures", debug_assertions))]
        let test_mutation = write && (self.access == Access::Initialize || effect_batch(&batch));
        tokio::task::spawn_blocking(move || {
            let timeout = || deadline.saturating_duration_since(Instant::now());
            #[cfg(all(feature = "atomic-test-fixtures", debug_assertions))]
            if test_mutation {
                // Exercise the installed CLI at the real engine boundary.
                match std::env::var("MIGRA_ATOMIC_FIXTURE_FAULT").as_deref() {
                    Ok("rollback") => {
                        let mut batch = batch;
                        batch.push(Statement::sql("INSERT INTO _migra_guard (id) VALUES (0)"));
                        return driver.query(&batch, write, timeout());
                    }
                    Ok("drop-reply") => {
                        fixture_gate().map_err(|_| Failure::BeforeDispatch)?;
                        driver.query(&batch, write, timeout())?;
                        return Err(Failure::Indeterminate);
                    }
                    Ok("hold-before") => {
                        fixture_gate().map_err(|_| Failure::BeforeDispatch)?;
                    }
                    Ok("hold-after") => {
                        let result = driver.query(&batch, write, timeout())?;
                        fixture_gate().map_err(|_| Failure::Indeterminate)?;
                        return Ok(result);
                    }
                    _ => {}
                }
            }
            driver.query(&batch, write, timeout())
        })
        .await
        .map_err(|_| Failure::Indeterminate)?
    }

    /// Two read batches, the second also rereading the schema table.
    async fn catalog(&mut self) -> Result<catalog::Catalog, PortError> {
        let prepared = self.prepared;
        let d1 = prepared.is_d1();
        let mut first = self
            .query(vec![catalog::objects()], false)
            .await
            .map_err(|f| prepared.fault(f))?;
        let (entries, batch) = catalog::details(
            first.pop().ok_or_else(|| corrupt(&prepared.publications))?,
            d1,
        )
        .map_err(|f| prepared.catalog_fault(f))?;
        // Let a journey change the schema between the two read batches, or stop
        // the program the way a broken dependency would.
        #[cfg(all(feature = "atomic-test-fixtures", debug_assertions))]
        match std::env::var("MIGRA_ATOMIC_FIXTURE_FAULT").as_deref() {
            Ok("hold-catalog") => tokio::task::spawn_blocking(fixture_gate)
                .await
                .map_err(|_| corrupt(&prepared.publications))?
                .map_err(|_| corrupt(&prepared.publications))?,
            Ok("panic-catalog") => panic!("fixture dependency text"),
            _ => {}
        }
        let second = self
            .query(batch, false)
            .await
            .map_err(|f| prepared.fault(f))?;
        catalog::assemble(entries, second, d1).map_err(|f| prepared.catalog_fault(f))
    }

    async fn snapshot(&mut self, operation: Option<&Operation>) -> Result<Snapshot, PortError> {
        let prepared = self.prepared;
        let mut first = self
            .query(vec![journal::objects()], false)
            .await
            .map_err(|f| prepared.fault(f))?;
        let objects =
            journal::decode::<Object>(first.pop().ok_or_else(|| corrupt(&prepared.publications))?)
                .map_err(|f| prepared.fault(f))?;
        match journal::has_authority(&objects) {
            Some(false) => Ok(Snapshot {
                objects,
                head: None,
                witness: None,
            }),
            Some(true) => {
                let mut batch = vec![journal::head(), journal::objects()];
                batch.extend(operation.and_then(Operation::columns_query));
                let mut result = self
                    .query(batch, false)
                    .await
                    .map_err(|f| prepared.fault(f))?
                    .into_iter();
                let head = prepared
                    .head(result.next())
                    .ok_or_else(|| corrupt(&prepared.publications))?;
                let objects = journal::decode::<Object>(
                    result
                        .next()
                        .ok_or_else(|| corrupt(&prepared.publications))?,
                )
                .map_err(|f| prepared.fault(f))?;
                if journal::has_authority(&objects) != Some(true) || objects.len() > 10_000 {
                    return Err(corrupt(&prepared.publications));
                }
                let columns = result
                    .next()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|mut row| match row.remove("name") {
                        Some(serde_json::Value::String(name)) => Ok(name),
                        _ => Err(corrupt(&prepared.publications)),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let witness = operation.and_then(|ddl| ddl.observe(&objects, &columns));
                Ok(Snapshot {
                    objects,
                    head: Some(head),
                    witness,
                })
            }
            None => Err(corrupt(&prepared.publications)),
        }
    }
}

fn before_transport(error: PortError) -> Failure {
    match error.code {
        ErrorCode::Denied | ErrorCode::Conflict | ErrorCode::NotFound => Failure::Denied,
        ErrorCode::BudgetExceeded => Failure::Limit,
        _ => Failure::BeforeDispatch,
    }
}

#[cfg(all(feature = "atomic-test-fixtures", debug_assertions))]
fn effect_batch(batch: &[Statement]) -> bool {
    batch.iter().any(|statement| {
        statement
            .sql
            .contains("schema_version = schema_version + 1")
    })
}

#[cfg(all(feature = "atomic-test-fixtures", debug_assertions))]
fn fixture_gate() -> Result<(), std::io::Error> {
    let gate = std::env::var_os("MIGRA_ATOMIC_FIXTURE_GATE")
        .map(PathBuf::from)
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    std::fs::write(gate.join("ready"), b"")?;
    let until = Instant::now() + Duration::from_secs(20);
    while !gate.join("continue").is_file() {
        if Instant::now() >= until {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

struct Snapshot {
    objects: Vec<Object>,
    head: Option<Head>,
    witness: Option<migra_sqlite_schema::Witness>,
}

fn owner_from(key: &c::HistoryKey) -> Owner {
    Owner {
        physical: key.physical_target_id.as_str().into(),
        incarnation: key.target_incarnation.as_str().into(),
        project: key.project_id.as_str().into(),
        scope: key.scope_id.as_str().into(),
        graph: key.graph_id.as_str().into(),
    }
}

fn valid_until(value: &str) -> bool {
    value
        .parse::<jiff::Timestamp>()
        .is_ok_and(|limit| limit > jiff::Timestamp::now())
}

fn start_stamp(publications: &Publications) -> Result<ObservationStamp, PortError> {
    let observed_at = migra_host::clock::observe()
        .map_err(|_| error(publications, ErrorCode::Unavailable))?
        .utc;
    Ok(ObservationStamp {
        observed_at,
        evidence: vec![],
    })
}

fn revision(value: i64) -> c::Revision {
    StandardScalars
        .revision(value.to_string())
        .expect("a signed SQLite revision has a valid scalar form")
}

fn revisions(value: Revisions) -> AtomicRevisions {
    AtomicRevisions {
        authority: revision(value.authority),
        schema: revision(value.schema),
    }
}

fn observation_target(target: &AuthorityLookupTarget) -> CredentialTarget {
    match target {
        AuthorityLookupTarget::Bootstrap { recovery } => CredentialTarget::Unresolved {
            target: recovery.target.clone(),
        },
        AuthorityLookupTarget::Resolved { target } => CredentialTarget::Resolved {
            target: target.as_ref().clone(),
        },
    }
}

fn call<'a>(
    context: &'a UseCaseContext,
    auth: &'a AuthHandle,
    credential: Option<CredentialLease<'a>>,
) -> AtomicCall<'a> {
    AtomicCall {
        ctx: &context.call,
        auth,
        actor: &context.actor,
        credential,
    }
}
