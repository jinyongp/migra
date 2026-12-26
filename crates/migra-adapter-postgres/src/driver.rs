//! Owned PostgreSQL transport. These replies are not authority, effect receipts,
//! transaction completion or permission to retry. Higher layers bind the exact
//! operation, original guard/session and atomically persisted receipt.
use rustls::{
    ClientConfig, RootCertStore,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName},
};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    task::{AbortHandle, JoinHandle},
    time::timeout_at,
};
use tokio_postgres::{
    Client, Config, NoTls, Statement,
    config::{ChannelBinding, SslMode},
    types::{ToSql, Type},
};
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

mod framing;
mod rows;
mod transaction;
pub use rows::{QueryLimits, QueryReply, QueryValue};
pub use transaction::{
    PgTransaction, TransactionEndCommand, TransactionEndFailure, TransactionEndReply,
    TransactionIsolation, TransactionMode,
};

// Upstream logs SQL and ToSql Debug values. This build invariant keeps those
// branches disabled regardless of a process logger or runtime verbosity flags.
const _: () = assert!(matches!(log::STATIC_MAX_LEVEL, log::LevelFilter::Off));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverFailureCode {
    InvalidConfiguration,
    BudgetExceeded,
    InvalidTrust,
    NoRuntime,
    Deadline,
    SessionUnavailable,
    ServerRejected,
    TransportOrProtocol,
    UnsupportedServer,
    ForeignStatement,
    InvalidReply,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverStage {
    BeforeRequest,
    Connecting,
    Preparing,
    Executing,
    Cancelling,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DriverFailure {
    pub code: DriverFailureCode,
    pub stage: DriverStage,
    /// The driver's typed five-character SQLSTATE only. No server message,
    /// query, parameters, credential, connection URL or raw driver exception.
    pub sqlstate: Option<String>,
}
fn fail(code: DriverFailureCode, stage: DriverStage) -> DriverFailure {
    DriverFailure {
        code,
        stage,
        sqlstate: None,
    }
}
fn driver_error(error: tokio_postgres::Error, stage: DriverStage) -> DriverFailure {
    match error.as_db_error() {
        Some(db) => server_error(db.code().code(), stage),
        None => fail(DriverFailureCode::TransportOrProtocol, stage),
    }
}
fn server_error(sqlstate: &str, stage: DriverStage) -> DriverFailure {
    if sqlstate.len() != 5
        || !sqlstate
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return fail(DriverFailureCode::InvalidReply, stage);
    }
    DriverFailure {
        code: DriverFailureCode::ServerRejected,
        stage,
        sqlstate: Some(sqlstate.into()),
    }
}
fn response_error(
    state: &SessionState,
    error: tokio_postgres::Error,
    stage: DriverStage,
) -> DriverFailure {
    if error.as_db_error().is_some() {
        return driver_error(error, stage);
    }
    match state.read_failure.load(Ordering::Acquire) {
        framing::READ_BUDGET => fail(DriverFailureCode::BudgetExceeded, stage),
        framing::READ_INVALID => fail(DriverFailureCode::InvalidReply, stage),
        _ => driver_error(error, stage),
    }
}

/// Explicit fixed trust roots and crypto implementation; there is no system
/// certificate discovery, global provider installation or certificate bypass.
#[derive(Clone)]
pub struct TlsTrust(Arc<ClientConfig>);
impl TlsTrust {
    pub fn new(
        certificates: Vec<Vec<u8>>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, DriverFailure> {
        if certificates.len() > 256 {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::BeforeRequest,
            ));
        }
        if certificates.is_empty() {
            return Err(fail(
                DriverFailureCode::InvalidTrust,
                DriverStage::BeforeRequest,
            ));
        }
        let mut total = 0usize;
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            total = total
                .checked_add(certificate.len())
                .ok_or_else(|| fail(DriverFailureCode::InvalidTrust, DriverStage::BeforeRequest))?;
            if certificate.len() > 65536 || total > 1024 * 1024 {
                return Err(fail(
                    DriverFailureCode::BudgetExceeded,
                    DriverStage::BeforeRequest,
                ));
            }
            if certificate.is_empty() {
                return Err(fail(
                    DriverFailureCode::InvalidTrust,
                    DriverStage::BeforeRequest,
                ));
            }
            roots
                .add(CertificateDer::from(certificate))
                .map_err(|_| fail(DriverFailureCode::InvalidTrust, DriverStage::BeforeRequest))?;
        }
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| fail(DriverFailureCode::InvalidTrust, DriverStage::BeforeRequest))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self(Arc::new(config)))
    }
    fn connector(&self) -> MakeRustlsConnect {
        MakeRustlsConnect::new(self.0.as_ref().clone())
    }
}

/// How the bytes travel. The caller names one; neither falls back to the other.
#[derive(Clone)]
pub enum Protection {
    Tls(TlsTrust),
    /// Plaintext, for a loopback address only: it never leaves this machine.
    Loopback,
}

/// Owned foreground authentication input. No Debug/Clone/serialization or raw
/// accessor. The auth lease's authorized builtin consumer constructs this value.
/// The third-party driver necessarily owns its own authentication work buffers.
pub struct Password(Zeroizing<Vec<u8>>);
impl Password {
    pub fn new(bytes: Vec<u8>) -> Result<Self, DriverFailure> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() > 32768 {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::BeforeRequest,
            ));
        }
        if bytes.is_empty() || bytes.contains(&0) {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(Self(bytes))
    }
}
#[derive(Clone)]
pub struct Endpoint {
    /// Explicit resolved address prevents DNS/environment/host-list fallback.
    pub address: IpAddr,
    pub port: u16,
    pub server_name: String,
    pub database: String,
    pub user: String,
    pub application_name: String,
    pub connect_timeout: Duration,
}
impl Endpoint {
    pub(crate) fn validate(&self) -> Result<(), DriverFailure> {
        let text = |value: &str| {
            !value.is_empty() && value.len() <= 1024 && !value.chars().any(char::is_control)
        };
        if self.port == 0
            || !text(&self.database)
            || !text(&self.user)
            || self.database.len() > 63
            || self.user.len() > 63
            || !text(&self.application_name)
            || self.server_name.len() > 253
            || ServerName::try_from(self.server_name.clone()).is_err()
            || self.connect_timeout.is_zero()
            || self.connect_timeout > Duration::from_secs(60)
        {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(())
    }
    fn config(
        &self,
        password: &Password,
        protection: &Protection,
    ) -> Result<Config, DriverFailure> {
        self.validate()?;
        let (tls, binding) = match protection {
            Protection::Tls(_) => (SslMode::Require, ChannelBinding::Require),
            Protection::Loopback if self.address.is_loopback() => {
                (SslMode::Disable, ChannelBinding::Disable)
            }
            Protection::Loopback => {
                return Err(fail(
                    DriverFailureCode::InvalidConfiguration,
                    DriverStage::BeforeRequest,
                ));
            }
        };
        let mut config = Config::new();
        config
            .host(&self.server_name)
            .hostaddr(self.address)
            .port(self.port)
            .user(&self.user)
            .dbname(&self.database)
            .application_name(&self.application_name)
            .password(password.0.as_slice())
            .connect_timeout(self.connect_timeout)
            .ssl_mode(tls)
            .channel_binding(binding)
            .options("-csearch_path=pg_catalog");
        Ok(config)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerRequirement {
    pub major: u16,
    pub minimum_version_num: u32,
}

/// Whether Migra supports a server of this `server_version_num`.
pub(crate) fn supported(version: u32) -> bool {
    [17, 18].contains(&(version / 10000))
}

impl ServerRequirement {
    pub(crate) fn valid(self) -> bool {
        supported(self.minimum_version_num)
            && self.minimum_version_num / 10000 == u32::from(self.major)
    }
    fn accepts(self, version: u32) -> bool {
        self.valid()
            && version / 10000 == u32::from(self.major)
            && version >= self.minimum_version_num
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DriverLimits {
    pub statement_bytes: usize,
    pub parameters: usize,
    pub columns: usize,
    pub response_frame_bytes: usize,
    /// Cumulative plaintext backend bytes for this original connection; there
    /// is no automatic budget reset or reconnection while a guard is owned.
    pub response_bytes: u64,
}
impl DriverLimits {
    pub(crate) fn valid(&self) -> bool {
        (1..=1024 * 1024).contains(&self.statement_bytes)
            && self.parameters <= 1024
            && self.columns <= 64
            && (5..=64 * 1024 * 1024).contains(&self.response_frame_bytes)
            && self.response_bytes >= self.response_frame_bytes as u64
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerSessionFacts {
    pub version_num: u32,
    pub backend_pid: i32,
    pub max_identifier_bytes: u32,
}
struct SessionState {
    poisoned: AtomicBool,
    read_failure: AtomicU8,
}
impl SessionState {
    fn new() -> Self {
        Self {
            poisoned: AtomicBool::new(false),
            read_failure: AtomicU8::new(0),
        }
    }
}
fn poison(state: &SessionState, abort: &AbortHandle) {
    state.poisoned.store(true, Ordering::Release);
    abort.abort();
}
struct AttemptFence {
    state: Arc<SessionState>,
    abort: AbortHandle,
    finished: bool,
}
impl AttemptFence {
    fn finish(mut self) {
        self.finished = true;
    }
}
impl Drop for AttemptFence {
    fn drop(&mut self) {
        if !self.finished {
            poison(&self.state, &self.abort);
        }
    }
}
/// Private session brand prevents passing a statement to another connection.
pub struct PreparedStatement {
    statement: Statement,
    state: Arc<SessionState>,
}
pub struct StatementReply {
    pub affected_rows: u64,
}
/// The server finished the opaque protocol request. This carries no atomic
/// group, effect receipt, rollback or managed-session validity guarantee.
pub struct OpaqueScriptReply;
pub struct PgSession {
    client: Client,
    connection: JoinHandle<Result<(), tokio_postgres::Error>>,
    state: Arc<SessionState>,
    route: Route,
    limits: DriverLimits,
    facts: ServerSessionFacts,
    guard_eligible: bool,
}
/// Where a cancellation goes, protected as its session is.
#[derive(Clone)]
struct Route {
    address: SocketAddr,
    protection: Protection,
}
async fn loopback(address: SocketAddr, stage: DriverStage) -> Result<TcpStream, DriverFailure> {
    let failed = |_| fail(DriverFailureCode::TransportOrProtocol, stage);
    let stream = TcpStream::connect(address).await.map_err(failed)?;
    stream.set_nodelay(true).map_err(failed)?;
    Ok(stream)
}
fn drive(
    connection: impl Future<Output = Result<(), tokio_postgres::Error>> + Send + 'static,
    state: &Arc<SessionState>,
) -> JoinHandle<Result<(), tokio_postgres::Error>> {
    let state = Arc::clone(state);
    tokio::spawn(async move {
        let result = connection.await;
        state.poisoned.store(true, Ordering::Release);
        result
    })
}
impl Drop for PgSession {
    fn drop(&mut self) {
        self.state.poisoned.store(true, Ordering::Release);
        self.connection.abort();
    }
}
impl PgSession {
    /// The owning provider limits this deadline by current authorization and
    /// credential-lease validity before calling. This transport grants neither.
    pub async fn connect(
        endpoint: Endpoint,
        password: Password,
        protection: Protection,
        requirement: ServerRequirement,
        limits: DriverLimits,
        deadline: Instant,
    ) -> Result<Self, DriverFailure> {
        if !requirement.valid() {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        let accepts = |version| requirement.accepts(version);
        Self::open(endpoint, password, protection, accepts, limits, deadline).await
    }

    /// Connect to a server whose version nothing has fixed yet.
    pub(crate) async fn connect_supported(
        endpoint: Endpoint,
        password: Password,
        protection: Protection,
        limits: DriverLimits,
        deadline: Instant,
    ) -> Result<Self, DriverFailure> {
        Self::open(endpoint, password, protection, supported, limits, deadline).await
    }

    async fn open(
        endpoint: Endpoint,
        password: Password,
        protection: Protection,
        accepts: impl Fn(u32) -> bool,
        limits: DriverLimits,
        deadline: Instant,
    ) -> Result<Self, DriverFailure> {
        if !limits.valid() {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        if Instant::now() >= deadline {
            return Err(fail(
                DriverFailureCode::Deadline,
                DriverStage::BeforeRequest,
            ));
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(fail(
                DriverFailureCode::NoRuntime,
                DriverStage::BeforeRequest,
            ));
        }
        let config = endpoint.config(&password, &protection)?;
        drop(password);
        let connect_deadline = deadline.min(Instant::now() + endpoint.connect_timeout);
        let state = Arc::new(SessionState::new());
        let route = Route {
            address: (endpoint.address, endpoint.port).into(),
            protection,
        };
        let (frame, total) = (limits.response_frame_bytes, limits.response_bytes);
        let refused = |error| response_error(&state, error, DriverStage::Connecting);
        let connected = async {
            match &route.protection {
                Protection::Tls(trust) => {
                    let tls = framing::Factory::new(trust.connector(), state.clone(), frame, total);
                    let (client, connection) = config.connect(tls).await.map_err(refused)?;
                    Ok((client, drive(connection, &state)))
                }
                Protection::Loopback => {
                    let stream = loopback(route.address, DriverStage::Connecting).await?;
                    let stream = framing::FrameStream::new(stream, state.clone(), frame, total);
                    let (client, connection) =
                        (config.connect_raw(stream, NoTls).await).map_err(refused)?;
                    Ok((client, drive(connection, &state)))
                }
            }
        };
        let (client, connection) = timeout_at(connect_deadline.into(), connected)
            .await
            .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Connecting))??;
        drop(config);
        let mut session = Self {
            client,
            connection,
            state,
            route,
            limits,
            facts: ServerSessionFacts {
                version_num: 0,
                backend_pid: 0,
                max_identifier_bytes: 0,
            },
            guard_eligible: true,
        };
        let fence = session.fence(deadline)?;
        let row = timeout_at(deadline.into(), session.client.query_one(
            "SELECT pg_catalog.current_setting('server_version_num')::integer, pg_catalog.pg_backend_pid(), pg_catalog.current_setting('max_identifier_length')::integer", &[])).await
            .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Connecting))?
            .map_err(|error| response_error(&session.state, error, DriverStage::Connecting))?;
        let version: i32 = row
            .try_get(0)
            .map_err(|_| fail(DriverFailureCode::InvalidReply, DriverStage::Connecting))?;
        let pid: i32 = row
            .try_get(1)
            .map_err(|_| fail(DriverFailureCode::InvalidReply, DriverStage::Connecting))?;
        let max_identifier: i32 = row
            .try_get(2)
            .map_err(|_| fail(DriverFailureCode::InvalidReply, DriverStage::Connecting))?;
        if pid <= 0 || version <= 0 || max_identifier < 63 || !accepts(version as u32) {
            return Err(fail(
                DriverFailureCode::UnsupportedServer,
                DriverStage::Connecting,
            ));
        }
        session.facts = ServerSessionFacts {
            version_num: version as u32,
            backend_pid: pid,
            max_identifier_bytes: max_identifier as u32,
        };
        fence.finish();
        Ok(session)
    }
    /// These are connection observations, never physical identity or authority.
    pub fn facts(&self) -> ServerSessionFacts {
        self.facts
    }
    pub(crate) fn invalidate(&self) {
        poison(&self.state, &self.connection.abort_handle());
    }
    pub(crate) fn admit_fresh_guard(&mut self) -> Result<(), DriverFailure> {
        if !std::mem::replace(&mut self.guard_eligible, false) {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(())
    }
    fn fence(&self, deadline: Instant) -> Result<AttemptFence, DriverFailure> {
        tokio::runtime::Handle::try_current()
            .map_err(|_| fail(DriverFailureCode::NoRuntime, DriverStage::BeforeRequest))?;
        if self.state.poisoned.load(Ordering::Acquire)
            || self.client.is_closed()
            || self.connection.is_finished()
        {
            return Err(fail(
                DriverFailureCode::SessionUnavailable,
                DriverStage::BeforeRequest,
            ));
        }
        if Instant::now() >= deadline {
            return Err(fail(
                DriverFailureCode::Deadline,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(AttemptFence {
            state: self.state.clone(),
            abort: self.connection.abort_handle(),
            finished: false,
        })
    }
    pub async fn prepare(
        &mut self,
        sql: &str,
        types: &[Type],
        deadline: Instant,
    ) -> Result<PreparedStatement, DriverFailure> {
        self.guard_eligible = false;
        if sql.len() > self.limits.statement_bytes || types.len() > self.limits.parameters {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::BeforeRequest,
            ));
        }
        if sql.is_empty() || sql.contains('\0') || types.contains(&Type::UNKNOWN) {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        let fence = self.fence(deadline)?;
        // PostgreSQL parses the single statement, including quoted/procedural
        // bodies. No string splitting or multi-statement fallback exists here.
        let statement = timeout_at(deadline.into(), self.client.prepare_typed(sql, types))
            .await
            .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Preparing))?
            .map_err(|error| response_error(&self.state, error, DriverStage::Preparing))?;
        if statement.columns().len() > self.limits.columns {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::Preparing,
            ));
        }
        if statement.params() != types {
            return Err(fail(
                DriverFailureCode::InvalidReply,
                DriverStage::Preparing,
            ));
        }
        fence.finish();
        Ok(PreparedStatement {
            statement,
            state: self.state.clone(),
        })
    }
    pub async fn execute(
        &mut self,
        statement: &PreparedStatement,
        parameters: &[&(dyn ToSql + Sync)],
        deadline: Instant,
    ) -> Result<StatementReply, DriverFailure> {
        if !Arc::ptr_eq(&statement.state, &self.state) {
            return Err(fail(
                DriverFailureCode::ForeignStatement,
                DriverStage::BeforeRequest,
            ));
        }
        if parameters.len() != statement.statement.params().len()
            || !statement.statement.columns().is_empty()
        {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        let fence = self.fence(deadline)?;
        let affected_rows = timeout_at(
            deadline.into(),
            self.client.execute(&statement.statement, parameters),
        )
        .await
        .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Executing))?
        .map_err(|error| response_error(&self.state, error, DriverStage::Executing))?;
        fence.finish();
        Ok(StatementReply { affected_rows })
    }
    pub fn control(&self) -> PgControl {
        PgControl {
            token: self.client.cancel_token(),
            state: self.state.clone(),
            abort: self.connection.abort_handle(),
            route: self.route.clone(),
        }
    }
    pub async fn opaque_script(
        &mut self,
        sql: &str,
        deadline: Instant,
    ) -> Result<OpaqueScriptReply, DriverFailure> {
        self.guard_eligible = false;
        if sql.len() > self.limits.statement_bytes {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::BeforeRequest,
            ));
        }
        if sql.is_empty() || sql.contains('\0') {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        let _fence = self.fence(deadline)?;
        // Arbitrary SQL can change transaction/session/guard state. It is a
        // separate capability: never split it, promote it to an atomic group,
        // or reuse the session for subsequent managed receipt writes.
        self.state.poisoned.store(true, Ordering::Release);
        timeout_at(deadline.into(), self.client.batch_execute(sql))
            .await
            .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Executing))?
            .map_err(|error| response_error(&self.state, error, DriverStage::Executing))?;
        // Deliberately keep the fence unfinished even on a successful reply.
        // Reconciliation/observation uses a new independently guarded session.
        Ok(OpaqueScriptReply)
    }
}
pub struct PgControl {
    token: tokio_postgres::CancelToken,
    state: Arc<SessionState>,
    abort: AbortHandle,
    route: Route,
}
/// Cancellation transport completion says nothing about effect rollback or
/// backend termination. Resume/reconciliation requires a newly guarded session.
pub struct CancellationSent;
impl PgControl {
    pub async fn cancel(&self, deadline: Instant) -> Result<CancellationSent, DriverFailure> {
        // Poison BEFORE cancellation: a concurrent task cannot reuse this
        // original connection after the control attempt or its cancellation.
        poison(&self.state, &self.abort);
        tokio::runtime::Handle::try_current()
            .map_err(|_| fail(DriverFailureCode::NoRuntime, DriverStage::BeforeRequest))?;
        if Instant::now() >= deadline {
            return Err(fail(
                DriverFailureCode::Deadline,
                DriverStage::BeforeRequest,
            ));
        }
        let sent = async {
            match &self.route.protection {
                Protection::Tls(trust) => self.token.cancel_query(trust.connector()).await,
                Protection::Loopback => {
                    let stream = loopback(self.route.address, DriverStage::Cancelling).await?;
                    self.token.cancel_query_raw(stream, NoTls).await
                }
            }
            .map_err(|error| driver_error(error, DriverStage::Cancelling))
        };
        timeout_at(deadline.into(), sent)
            .await
            .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Cancelling))??;
        Ok(CancellationSent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn server_failure_export_retains_only_a_valid_fixed_width_sqlstate() {
        for state in ["23505", "40001", "57014", "P0001", "XX000"] {
            let failure = server_error(state, DriverStage::Executing);
            assert_eq!(failure.code, DriverFailureCode::ServerRejected);
            assert_eq!(failure.sqlstate.as_deref(), Some(state));
        }
        for invalid in ["", "abcde", "42\n01", "this is not a SQLSTATE", "秘密"] {
            assert_eq!(
                server_error(invalid, DriverStage::Executing),
                DriverFailure {
                    code: DriverFailureCode::InvalidReply,
                    stage: DriverStage::Executing,
                    sqlstate: None,
                }
            );
        }
    }
    #[test]
    fn upstream_raw_sql_and_parameter_logging_is_compiled_out() {
        assert!(matches!(log::STATIC_MAX_LEVEL, log::LevelFilter::Off));
        assert!(!log::log_enabled!(log::Level::Debug));
        struct Sensitive;
        impl std::fmt::Debug for Sensitive {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("a protected parameter must not enter Debug formatting")
            }
        }
        log::debug!("upstream parameter branch: {:?}", Sensitive);
    }
    fn endpoint() -> Endpoint {
        Endpoint {
            address: "127.0.0.1".parse().unwrap(),
            port: 5432,
            server_name: "database.example".into(),
            database: "tenant/任意".into(),
            user: "scoped-user".into(),
            application_name: "migra".into(),
            connect_timeout: Duration::from_secs(3),
        }
    }
    #[test]
    fn startup_database_and_role_identifiers_cannot_exceed_the_fixed_byte_profile() {
        let mut configured = endpoint();
        configured.database = "界".repeat(21);
        configured.user = "a".repeat(63);
        configured.validate().unwrap();
        configured.database.push('a');
        assert_eq!(
            configured.validate().unwrap_err().code,
            DriverFailureCode::InvalidConfiguration
        );
        configured.database = "db".into();
        configured.user.push('a');
        assert_eq!(
            configured.validate().unwrap_err().stage,
            DriverStage::BeforeRequest
        );
    }
    #[test]
    fn abandoned_attempt_poisoning_precedes_abort_and_confirmed_reply_keeps_the_session_usable() {
        // A single-thread in-memory scheduler: no socket, database, process,
        // OS thread or native filesystem fixture is started by this test.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let task = tokio::spawn(std::future::pending::<u8>());
            let state = Arc::new(SessionState::new());
            drop(AttemptFence {
                state: state.clone(),
                abort: task.abort_handle(),
                finished: false,
            });
            assert!(state.poisoned.load(Ordering::Acquire));
            assert!(task.await.unwrap_err().is_cancelled());
            let task = tokio::spawn(async { 7 });
            let state = Arc::new(SessionState::new());
            AttemptFence {
                state: state.clone(),
                abort: task.abort_handle(),
                finished: false,
            }
            .finish();
            assert!(!state.poisoned.load(Ordering::Acquire));
            assert_eq!(task.await.unwrap(), 7);
        });
    }
    #[test]
    fn explicit_connection_configuration_has_one_address_strict_tls_and_no_environment_fallback() {
        let settings = endpoint();
        let password = || Password::new(b"test-only".to_vec()).unwrap();
        let tls = Protection::Tls(TlsTrust(Arc::new(
            ClientConfig::builder_with_provider(crate::crypto::builtin_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth(),
        )));
        let config = settings.config(&password(), &tls).unwrap();
        assert_eq!(config.get_hostaddrs(), &[settings.address]);
        assert_eq!(config.get_hosts().len(), 1);
        assert_eq!(config.get_ports(), &[5432]);
        assert_eq!(config.get_ssl_mode(), SslMode::Require);
        assert_eq!(config.get_channel_binding(), ChannelBinding::Require);
        assert_eq!(config.get_user(), Some("scoped-user"));
        assert_eq!(config.get_dbname(), Some("tenant/任意"));
        assert_eq!(config.get_options(), Some("-csearch_path=pg_catalog"));
        assert!(Password::new(vec![]).is_err());
        assert!(Password::new(vec![0]).is_err());
        assert!(Password::new(vec![1; 32769]).is_err());
        for invalid in ["", "/tmp/socket", "bad\0name"] {
            let mut bad = endpoint();
            bad.server_name = invalid.into();
            assert!(bad.config(&password(), &tls).is_err());
        }
        // Plaintext is never offered beyond this machine.
        for address in ["127.0.0.1", "127.8.0.9", "::1"] {
            let mut local = endpoint();
            local.address = address.parse().unwrap();
            let config = local.config(&password(), &Protection::Loopback).unwrap();
            assert_eq!(config.get_ssl_mode(), SslMode::Disable);
        }
        for address in ["10.0.0.1", "0.0.0.0", "::", "::ffff:10.0.0.1", "fe80::1"] {
            let mut remote = endpoint();
            remote.address = address.parse().unwrap();
            let refused = remote.config(&password(), &Protection::Loopback);
            assert_eq!(
                refused.unwrap_err().code,
                DriverFailureCode::InvalidConfiguration
            );
        }
    }
    #[test]
    fn server_and_resource_requirements_are_explicit_and_never_cross_major_fallback() {
        let requirement = ServerRequirement {
            major: 17,
            minimum_version_num: 170009,
        };
        assert!(!requirement.accepts(170008));
        assert!(requirement.accepts(170009));
        assert!(!requirement.accepts(180001));
        assert!(
            !ServerRequirement {
                major: 16,
                minimum_version_num: 160001
            }
            .valid()
        );
        assert!(
            !ServerRequirement {
                major: 18,
                minimum_version_num: 170009
            }
            .valid()
        );
        assert!(
            DriverLimits {
                statement_bytes: 4096,
                parameters: 0,
                columns: 0,
                response_frame_bytes: 65536,
                response_bytes: 1024 * 1024
            }
            .valid()
        );
        assert!(
            !DriverLimits {
                statement_bytes: 0,
                parameters: 0,
                columns: 0,
                response_frame_bytes: 65536,
                response_bytes: 1024 * 1024
            }
            .valid()
        );
        assert!(
            !DriverLimits {
                statement_bytes: 4096,
                parameters: 1025,
                columns: 0,
                response_frame_bytes: 65536,
                response_bytes: 1024 * 1024
            }
            .valid()
        );
    }
}
