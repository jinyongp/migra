//! Fixed record CAS and original-result journal. Payload semantics belong to the
//! authenticated record codec; no opaque bytes are promoted to validated reports.
use super::scope_history::Footprint;
use super::*;
use crate::{
    observation::relations_absent, record_codec::PostgresRecordCodec, sql::GeneratedStatement,
};
use migra_app::execution::{ArtifactRef, BootstrapContext, EffectId, RunId};

#[path = "reverse_table.rs"]
mod reverse_table;
pub use reverse_table::{
    AbsentColumnWitness, AddedColumnWitness, CreatedTableWitness, OriginalTable, ReverseWitness,
};
#[path = "sql_files.rs"]
mod sql_files;
pub(crate) use sql_files::file_state;
pub use sql_files::{
    FailedSqlFile, FileRecord, FileRefusal, FileState, FileStep, NewHistory, RecordedValue,
    SqlFile, SqlFileBefore, SqlFileFailure, version_table_holds, version_table_usable,
};

const READ_RECORD: &str = "SELECT revision, record FROM \"_migra\".\"records\" WHERE namespace = $1 AND id_left = $2 AND id_right = $3 FOR UPDATE";
const OBSERVE_RECORD: &str = "SELECT revision, record FROM \"_migra\".\"records\" WHERE namespace = $1 AND id_left = $2 AND id_right = $3";
const READ_JOURNAL: &str = "SELECT namespace, id_left, id_right, expected_record_revision, expected_authority_revision, meaning_domain, meaning_sha256, record, result_record_revision, result_authority_revision FROM \"_migra\".\"journal\" WHERE request_id = $1";
pub(super) const INSERT_RECORD: &str = "INSERT INTO \"_migra\".\"records\" (namespace, id_left, id_right, revision, record) VALUES ($1, $2, $3, 1, $4)";
pub(super) const UPDATE_RECORD: &str = "UPDATE \"_migra\".\"records\" SET revision = revision + 1, record = $4 WHERE namespace = $1 AND id_left = $2 AND id_right = $3 AND revision = $5";
const ADVANCE: &str = "UPDATE \"_migra\".\"authority\" SET revision = revision + 1 WHERE singleton AND revision = $1 AND physical_target_id = $2 AND target_incarnation = $3";
const JOURNAL: &str = "INSERT INTO \"_migra\".\"journal\" (request_id, namespace, id_left, id_right, expected_record_revision, expected_authority_revision, meaning_domain, meaning_sha256, record, result_record_revision, result_authority_revision) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)";

#[derive(Clone, Eq, PartialEq)]
pub struct AuthorityIdentity {
    pub physical_target_id: PhysicalTargetId,
    pub target_incarnation: IncarnationId,
}
#[derive(Clone, Eq, PartialEq)]
pub enum LedgerRecordKey {
    Admission { request_id: RequestId },
    Reservation { request_id: RequestId },
    Run { run_id: RunId },
    Effect { run_id: RunId, effect_id: EffectId },
}
impl LedgerRecordKey {
    fn validate(&self) -> Result<(), DriverFailure> {
        let (namespace, left, right) = self.parts();
        if left.len() > 1024
            || right.len() > 1024
            || namespace == "admission" && super::scope_admission::reserved(left)
        {
            return Err(failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(())
    }
    fn parts(&self) -> (&'static str, &str, &str) {
        match self {
            Self::Admission { request_id } => ("admission", request_id.as_str(), ""),
            Self::Reservation { request_id } => ("reservation", request_id.as_str(), ""),
            Self::Run { run_id } => ("run", run_id.as_str(), ""),
            Self::Effect { run_id, effect_id } => ("effect", run_id.as_str(), effect_id.as_str()),
        }
    }
}
#[derive(Clone, Eq, PartialEq)]
pub struct LedgerMutation {
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub authority: AuthorityIdentity,
    pub expected_authority_revision: i64,
    pub key: LedgerRecordKey,
    /// None means absent, never any/current revision.
    pub expected_record_revision: Option<i64>,
    pub record: Vec<u8>,
}

/// Exact observations supplied by the admitted retained scope and plan.
/// Guards recheck them on the transaction that would commit the effect.
pub struct ScopedLedgerTarget<'a> {
    pub endpoint: &'a Endpoint,
    pub context: &'a BootstrapContext,
    pub scope: &'a ArtifactRef,
    pub schemas: &'a [String],
    pub absent_relations: &'a [(String, String)],
    pub codec: &'a PostgresRecordCodec,
}

pub struct ScopedEffectOrigin {
    pub request: RequestId,
    pub run: RunId,
    pub effect: EffectId,
    pub revision: i64,
}

pub struct ReverseHistory<'a> {
    pub origin: &'a ScopedEffectOrigin,
    pub revision_budget: u32,
}
impl LedgerMutation {
    fn validate(&self) -> Result<(), DriverFailure> {
        self.key.validate()?;
        let (_, left, right) = self.key.parts();
        if self.request_id.as_str().len() > 1024
            || left.len() > 1024
            || right.len() > 1024
            || self.authority.physical_target_id.as_str().len() > 1024
            || self.authority.target_incarnation.as_str().len() > 1024
            || !(1..i64::MAX).contains(&self.expected_authority_revision)
            || self
                .expected_record_revision
                .is_some_and(|r| !(1..i64::MAX).contains(&r))
            || self.meaning_digest.domain().as_str().len() > 4096
            || self.record.is_empty()
            || self.record.len() > RECORD_LIMIT
        {
            return Err(failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(())
    }
}
pub struct LedgerRecordReceipt {
    pub key: LedgerRecordKey,
    pub record_revision: i64,
    pub authority_revision: i64,
    pub record: Vec<u8>,
}
pub enum LedgerPreparation<'a> {
    Original(LedgerRecordReceipt),
    Conflict,
    /// Another session holds what a SQL file needs. Nothing was compared.
    Busy,
    Ready(Box<PreparedLedgerMutation<'a>>),
}
/// The original transaction/meaning and proposed result are privately retained.
/// Generated schema effects and the exact result journal commit together. This
/// is storage/exclusion only; current authorization/profile admission is external.
pub struct PreparedLedgerMutation<'a> {
    transaction: GuardedTransaction<'a>,
    original: LedgerMutation,
    execution_failure: Option<DriverFailure>,
    schema_reverse: Option<(ReverseWitness, bool)>,
    metadata_only: bool,
    column_guard: Option<(AbsentColumnWitness, bool)>,
    bootstrap_table: Option<(String, bool)>,
    table_restore: Option<(migra_contracts::Digest, bool)>,
    sql_file: Option<sql_files::FileGuard>,
    footprint: Footprint,
}
pub enum LedgerWriteOutcome {
    Committed(LedgerRecordReceipt),
    NotCommitted {
        original: LedgerMutation,
        failure: BootstrapFailure,
        rollback_failure: Option<TransactionEndFailure>,
    },
    Unknown {
        original: LedgerMutation,
        failure: BootstrapFailure,
    },
}
pub enum LedgerRecordObservation {
    AuthorityMissing,
    OccupiedNamespace,
    DifferentAuthority,
    Found {
        record_revision: i64,
        observed_authority_revision: i64,
        record: Vec<u8>,
    },
    /// Current retained index only; never proof that a past effect did not run.
    AbsentCurrentIndex {
        observed_authority_revision: i64,
    },
}
impl PgSession {
    /// Verify every intervening revision in one read-only authority snapshot.
    /// The fixed plan still has to fence this global revision at dispatch.
    pub async fn scope_history_is_disjoint(
        &mut self,
        authority: &AuthorityIdentity,
        target: ScopedLedgerTarget<'_>,
        origin: &ScopedEffectOrigin,
        through: i64,
        revision_budget: u32,
        deadline: Instant,
    ) -> Result<bool, DriverFailure> {
        let base = origin.revision;
        if base < 1 || through < base {
            return Ok(false);
        }
        if through - base > i64::from(revision_budget) {
            return Err(failure(
                DriverFailureCode::BudgetExceeded,
                DriverStage::BeforeRequest,
            ));
        }
        let pid = self.facts().backend_pid;
        let mut transaction = self.transaction(mode(true), deadline).await?;
        let current = observe_metadata(&mut transaction, deadline).await?;
        let proven = if let AuthorityMetadataObservation::Found(metadata) = current
            && metadata.revision == through
            && scoped_authority_matches(
                &mut transaction,
                pid,
                &metadata,
                authority,
                &target,
                false,
                deadline,
            )
            .await?
        {
            verify_scoped_history(&mut transaction, origin, through, target.schemas, deadline)
                .await?
        } else {
            false
        };
        transaction.commit(deadline).await.map_err(end_error)?;
        Ok(proven)
    }

    /// A registered fixture must use its private database owner connection.
    /// Superusers and the owner remain trusted database administrators.
    pub async fn inspect_private_fixture(
        &mut self,
        authority: &AuthorityIdentity,
        target: ScopedLedgerTarget<'_>,
        require_empty: bool,
        deadline: Instant,
    ) -> Result<bool, DriverFailure> {
        let pid = self.facts().backend_pid;
        let mut transaction = self.transaction(mode(true), deadline).await?;
        let metadata = observe_metadata(&mut transaction, deadline).await?;
        let mut eligible = false;
        if let AuthorityMetadataObservation::Found(metadata) = metadata
            && (!require_empty || metadata.revision == 1)
            && scoped_authority_matches(
                &mut transaction,
                pid,
                &metadata,
                authority,
                &target,
                false,
                deadline,
            )
            .await?
        {
            eligible = private_database(&mut transaction, require_empty, deadline).await?;
        }
        transaction.commit(deadline).await.map_err(end_error)?;
        Ok(eligible)
    }

    /// Observe the original journal entry in a read-only transaction. A missing
    /// entry only establishes what was visible in this snapshot, unless the
    /// authority has left the revision the original must start from.
    pub async fn read_scoped_original(
        &mut self,
        original: &LedgerMutation,
        target: ScopedLedgerTarget<'_>,
        deadline: Instant,
    ) -> Result<OriginalLedgerObservation, BootstrapFailure> {
        let observe = async {
            original.validate()?;
            let pid = self.facts().backend_pid;
            let mut transaction = self.transaction(mode(true), deadline).await?;
            let metadata = observe_metadata(&mut transaction, deadline).await?;
            let AuthorityMetadataObservation::Found(metadata) = metadata else {
                transaction.commit(deadline).await.map_err(end_error)?;
                return Ok(OriginalLedgerObservation::DifferentAuthority);
            };
            let observation = if !scoped_authority_matches(
                &mut transaction,
                pid,
                &metadata,
                &original.authority,
                &target,
                false,
                deadline,
            )
            .await?
            {
                OriginalLedgerObservation::DifferentAuthority
            } else {
                match read_journal(&mut transaction, &original.request_id, deadline).await? {
                    Some(journal) if journal.matches(original) => {
                        OriginalLedgerObservation::Committed(journal.receipt(original.key.clone()))
                    }
                    Some(_) => OriginalLedgerObservation::DifferentRequest,
                    // Read before the journal, whose entries are never removed.
                    None if metadata.revision > original.expected_authority_revision => {
                        OriginalLedgerObservation::Superseded
                    }
                    None => OriginalLedgerObservation::Unconfirmed,
                }
            };
            transaction.commit(deadline).await.map_err(end_error)?;
            Ok(observation)
        };
        observe.await.map_err(BootstrapFailure::Driver)
    }

    pub async fn read_ledger_record(
        &mut self,
        identity: &AuthorityIdentity,
        key: &LedgerRecordKey,
        deadline: Instant,
    ) -> Result<LedgerRecordObservation, BootstrapFailure> {
        key.validate().map_err(BootstrapFailure::Driver)?;
        let mut transaction = self
            .transaction(mode(true), deadline)
            .await
            .map_err(BootstrapFailure::Driver)?;
        let observation = match observe_metadata(&mut transaction, deadline)
            .await
            .map_err(BootstrapFailure::Driver)?
        {
            AuthorityMetadataObservation::AbsentNamespace => {
                LedgerRecordObservation::AuthorityMissing
            }
            AuthorityMetadataObservation::OccupiedNamespace => {
                LedgerRecordObservation::OccupiedNamespace
            }
            AuthorityMetadataObservation::Found(metadata) => {
                if metadata.bootstrap.physical_target_id != identity.physical_target_id
                    || metadata.bootstrap.target_incarnation != identity.target_incarnation
                {
                    LedgerRecordObservation::DifferentAuthority
                } else {
                    let statement = transaction
                        .prepare(
                            OBSERVE_RECORD,
                            &[Type::TEXT, Type::TEXT, Type::TEXT],
                            deadline,
                        )
                        .await
                        .map_err(BootstrapFailure::Driver)?;
                    let (namespace, left, right) = key.parts();
                    let reply = transaction
                        .query(
                            &statement,
                            &[&namespace, &left, &right],
                            READ_LIMITS,
                            deadline,
                        )
                        .await
                        .map_err(BootstrapFailure::Driver)?;
                    match current_record(reply.into_rows()).map_err(BootstrapFailure::Driver)? {
                        Some((record_revision, record)) => LedgerRecordObservation::Found {
                            record_revision,
                            observed_authority_revision: metadata.revision,
                            record,
                        },
                        None => LedgerRecordObservation::AbsentCurrentIndex {
                            observed_authority_revision: metadata.revision,
                        },
                    }
                }
            }
        };
        transaction
            .commit(deadline)
            .await
            .map_err(BootstrapFailure::Finalization)?;
        Ok(observation)
    }
}

pub(crate) async fn private_database(
    transaction: &mut PgTransaction<'_>,
    require_empty: bool,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    const ISOLATED: &str = r#"SELECT
        d.datdba = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = SESSION_USER)
        AND NOT EXISTS (
            SELECT FROM pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) acl
            WHERE acl.grantee <> d.datdba AND acl.privilege_type = 'CONNECT'
        )
        AND NOT EXISTS (SELECT FROM pg_catalog.pg_auth_members m WHERE m.roleid = d.datdba)
        AND NOT EXISTS (
            SELECT FROM pg_catalog.pg_stat_activity a
            WHERE a.datid = d.oid AND a.backend_type = 'client backend' AND a.pid <> pg_catalog.pg_backend_pid()
        )
        AND NOT EXISTS (SELECT FROM pg_catalog.pg_event_trigger)
        AND (NOT $1 OR NOT EXISTS (
            SELECT FROM pg_catalog.pg_namespace n
            WHERE n.nspname NOT IN ('_migra', 'information_schema')
            AND pg_catalog.left(n.nspname, 3) <> 'pg_'
            AND (
                EXISTS (SELECT FROM pg_catalog.pg_class c WHERE c.relnamespace = n.oid)
                OR EXISTS (
                    SELECT FROM pg_catalog.pg_depend dep
                    WHERE dep.refclassid = 'pg_catalog.pg_namespace'::pg_catalog.regclass
                      AND dep.refobjid = n.oid
                )
            )
        ))
        FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database()"#;
    let stmt = transaction
        .prepare(ISOLATED, &[Type::BOOL], deadline)
        .await?;
    let rows = transaction
        .query(&stmt, &[&require_empty], READ_LIMITS, deadline)
        .await?;
    match rows.rows() {
        [row] if let [QueryValue::Boolean(value)] = row.as_slice() => Ok(*value),
        _ => Err(invalid()),
    }
}

pub enum OriginalLedgerObservation {
    Committed(LedgerRecordReceipt),
    DifferentAuthority,
    DifferentRequest,
    /// Another writer committed instead. The original did not, and never can.
    Superseded,
    Unconfirmed,
}

async fn scoped_authority_matches(
    transaction: &mut PgTransaction<'_>,
    pid: i32,
    metadata: &AuthorityMetadata,
    identity: &AuthorityIdentity,
    expected: &ScopedLedgerTarget<'_>,
    installing_scope: bool,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    if metadata.bootstrap.physical_target_id != identity.physical_target_id
        || metadata.bootstrap.target_incarnation != identity.target_incarnation
    {
        return Ok(false);
    }
    let physical = physical_identity(transaction, expected.endpoint, pid, deadline).await?;
    let bootstrap = expected
        .codec
        .restore_bootstrap(metadata)
        .map_err(|_| invalid())?;
    Ok(physical == identity.physical_target_id
        && if installing_scope {
            bootstrap.binding.context.project_id == expected.context.project_id
        } else {
            super::scope_admission::read(transaction, Some(expected.context), deadline)
                .await?
                .matches(
                    &bootstrap,
                    expected.context,
                    expected.scope,
                    Some(expected.schemas),
                )
        }
        && !expected.schemas.is_empty()
        && expected.schemas.len() <= 128
        && scope_matches(transaction, expected.schemas, deadline).await?)
}

async fn read_journal(
    transaction: &mut PgTransaction<'_>,
    request_id: &RequestId,
    deadline: Instant,
) -> Result<Option<Journal>, DriverFailure> {
    let statement = transaction
        .prepare(READ_JOURNAL, &[Type::TEXT], deadline)
        .await?;
    let reply = transaction
        .query(&statement, &[&request_id.as_str()], READ_LIMITS, deadline)
        .await?;
    Journal::decode(reply.into_rows())
}

async fn verify_scoped_history(
    transaction: &mut PgTransaction<'_>,
    origin: &ScopedEffectOrigin,
    through: i64,
    schemas: &[String],
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    // The local receipt locates the original effect. PostgreSQL authenticates
    // the starting revision even when no intervening revision is present.
    let original = read_journal(transaction, &origin.request, deadline).await?;
    if !matches!(original, Some(record) if record.namespace == "effect"
        && record.left == origin.run.as_str()
        && record.right == origin.effect.as_str()
        && record.result_authority == origin.revision)
    {
        return Ok(false);
    }
    if origin.revision == through {
        return Ok(true);
    }
    super::scope_history::disjoint(transaction, origin.revision, through, schemas, deadline).await
}

struct Journal {
    namespace: String,
    left: String,
    right: String,
    expected_record: i64,
    expected_authority: i64,
    domain: String,
    hash: Vec<u8>,
    record: Vec<u8>,
    result_record: i64,
    result_authority: i64,
}
impl Journal {
    fn decode(rows: Vec<Vec<QueryValue>>) -> Result<Option<Self>, DriverFailure> {
        if rows.is_empty() {
            return Ok(None);
        }
        if rows.len() != 1 {
            return Err(invalid());
        }
        let mut row = rows.into_iter().next().expect("one row").into_iter();
        fn text(value: Option<QueryValue>) -> Result<String, DriverFailure> {
            match value {
                Some(QueryValue::Text(value)) => Ok(value),
                _ => Err(invalid()),
            }
        }
        fn int(value: Option<QueryValue>) -> Result<i64, DriverFailure> {
            match value {
                Some(QueryValue::Int64(value)) => Ok(value),
                _ => Err(invalid()),
            }
        }
        fn bytes(value: Option<QueryValue>) -> Result<Vec<u8>, DriverFailure> {
            match value {
                Some(QueryValue::Bytes(value)) => Ok(value),
                _ => Err(invalid()),
            }
        }
        let value = Self {
            namespace: text(row.next())?,
            left: text(row.next())?,
            right: text(row.next())?,
            expected_record: int(row.next())?,
            expected_authority: int(row.next())?,
            domain: text(row.next())?,
            hash: bytes(row.next())?,
            record: bytes(row.next())?,
            result_record: int(row.next())?,
            result_authority: int(row.next())?,
        };
        if row.next().is_some()
            || value.hash.len() != 32
            || value.expected_record < 0
            || value.expected_record == i64::MAX
            || value.expected_authority <= 0
            || value.expected_authority == i64::MAX
            || value.result_record != value.expected_record + 1
            || value.result_authority != value.expected_authority + 1
            || value.record.is_empty()
            || value.record.len() > RECORD_LIMIT
            || !matches!(
                value.namespace.as_str(),
                "admission" | "reservation" | "run" | "effect"
            )
            || value.left.is_empty()
            || value.left.len() > 1024
            || value.right.len() > 1024
            || value.left.chars().any(char::is_control)
            || value.right.chars().any(char::is_control)
            || (value.namespace == "effect") != !value.right.is_empty()
            || value.domain.is_empty()
            || value.domain.len() > 4096
            || value.domain.contains('\0')
        {
            return Err(invalid());
        }
        Ok(Some(value))
    }
    fn matches(&self, request: &LedgerMutation) -> bool {
        let (namespace, left, right) = request.key.parts();
        self.namespace == namespace
            && self.left == left
            && self.right == right
            && self.expected_record == request.expected_record_revision.unwrap_or(0)
            && self.expected_authority == request.expected_authority_revision
            && self.domain == request.meaning_digest.domain().as_str()
            && self.hash == request.meaning_digest.bytes()
            && self.record == request.record
    }

    fn receipt(self, key: LedgerRecordKey) -> LedgerRecordReceipt {
        LedgerRecordReceipt {
            key,
            record_revision: self.result_record,
            authority_revision: self.result_authority,
            record: self.record,
        }
    }
}
fn current_record(rows: Vec<Vec<QueryValue>>) -> Result<Option<(i64, Vec<u8>)>, DriverFailure> {
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() != 1 {
        return Err(invalid());
    }
    let mut row = rows.into_iter().next().expect("one row").into_iter();
    match (row.next(), row.next(), row.next()) {
        (Some(QueryValue::Int64(revision)), Some(QueryValue::Bytes(record)), None)
            if revision > 0 && !record.is_empty() && record.len() <= RECORD_LIMIT =>
        {
            Ok(Some((revision, record)))
        }
        _ => Err(invalid()),
    }
}
impl DatabaseGuard {
    pub async fn prepare_ledger_mutation(
        &mut self,
        original: LedgerMutation,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        self.prepare_mutation(original, None, None, false, false, deadline)
            .await
    }

    pub async fn prepare_scoped_mutation(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        if expected.schemas.is_empty()
            || expected.schemas.len() > 128
            || expected.absent_relations.len() > 32
            || expected.absent_relations.iter().any(|(schema, name)| {
                !expected.schemas.contains(schema) || name.is_empty() || name.len() > 63
            })
        {
            return Err(failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        self.prepare_mutation(original, Some(expected), None, false, false, deadline)
            .await
    }

    pub async fn prepare_scoped_bootstrap_table(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        source: [&GeneratedStatement; 2],
        replacement: &GeneratedStatement,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        if original.expected_authority_revision != 1
            || original.expected_record_revision.is_some()
            || !matches!(original.key, LedgerRecordKey::Effect { .. })
            || !crate::sql::matches_folded_table(source, replacement)
            || !matches!(
                (replacement.command(), expected.absent_relations),
                (crate::sql::SchemaCommand::CreateTable(create), [(schema, table)])
                    if create.table.schema.as_str() == schema
                    && create.table.name.as_str() == table
                    && expected.schemas.contains(schema)
            )
        {
            return Err(failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        match self
            .prepare_scoped_mutation(original, expected, deadline)
            .await?
        {
            LedgerPreparation::Ready(mut pending) => {
                if private_database(&mut pending.transaction.transaction, true, deadline).await? {
                    pending.bootstrap_table = Some((replacement.sql().to_owned(), false));
                    Ok(LedgerPreparation::Ready(pending))
                } else {
                    rollback_conflict(pending.transaction, deadline).await
                }
            }
            prior => Ok(prior),
        }
    }

    /// Metadata adoption compares catalog state after acquiring a relation lock.
    pub async fn prepare_scoped_metadata_mutation(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        tables: &[OriginalTable<'_>],
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        if tables.is_empty()
            || tables.len() > 128
            || !expected.absent_relations.is_empty()
            || tables
                .iter()
                .any(|table| !expected.schemas.iter().any(|scope| scope == table.schema))
            || !matches!(original.key, LedgerRecordKey::Effect { .. })
        {
            return Err(invalid());
        }
        let prepared = self
            .prepare_mutation(original, Some(expected), None, true, false, deadline)
            .await?;
        match prepared {
            LedgerPreparation::Ready(mut pending) => {
                if reverse_table::verify_original_tables(
                    &mut pending.transaction.transaction,
                    tables,
                    true,
                    deadline,
                )
                .await?
                {
                    pending.metadata_only = true;
                    Ok(LedgerPreparation::Ready(pending))
                } else {
                    rollback_conflict(pending.transaction, deadline).await
                }
            }
            prior => Ok(prior),
        }
    }

    /// Bind a metadata baseline to the same repeatable-read inventory and CAS
    /// that the authority records. The effect does not certify other facets.
    pub async fn prepare_scoped_baseline(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        relation_columns: &serde_json::Value,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        if expected.schemas.is_empty()
            || expected.schemas.len() > 128
            || !expected.absent_relations.is_empty()
            || !matches!(original.key, LedgerRecordKey::Effect { .. })
        {
            return Err(invalid());
        }
        let schemas = expected.schemas;
        match self
            .prepare_mutation(original, Some(expected), None, false, false, deadline)
            .await?
        {
            LedgerPreparation::Ready(mut pending) => {
                let observed = crate::observation::relation_columns(
                    &mut pending.transaction.transaction,
                    schemas,
                    deadline,
                )
                .await?;
                if &observed != relation_columns {
                    return rollback_conflict(pending.transaction, deadline).await;
                }
                pending.metadata_only = true;
                Ok(LedgerPreparation::Ready(pending))
            }
            prior => Ok(prior),
        }
    }

    pub async fn prepare_scoped_empty_table_reverse(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        witness: &CreatedTableWitness,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        self.prepare_scoped_reverse(
            original,
            expected,
            &ReverseWitness::Table(witness.clone()),
            None,
            deadline,
        )
        .await
    }

    pub async fn prepare_scoped_reverse(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        witness: &ReverseWitness,
        history: Option<ReverseHistory<'_>>,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        if expected.schemas.is_empty()
            || expected.schemas.len() > 128
            || !expected.schemas.contains(&witness.relation().schema)
            || !expected.absent_relations.is_empty()
            || !matches!(original.key, LedgerRecordKey::Effect { .. })
        {
            return Err(failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        let through = original.expected_authority_revision;
        let schemas = expected.schemas;
        match self
            .prepare_mutation(
                original,
                Some(expected),
                Some(witness.clone()),
                true,
                false,
                deadline,
            )
            .await?
        {
            LedgerPreparation::Ready(mut pending) if let Some(history) = history => {
                let from = history.origin.revision;
                if from < 1 || from > through {
                    return rollback_conflict(pending.transaction, deadline).await;
                }
                if through - from > i64::from(history.revision_budget) {
                    return Err(failure(
                        DriverFailureCode::BudgetExceeded,
                        DriverStage::BeforeRequest,
                    ));
                }
                if !verify_scoped_history(
                    &mut pending.transaction.transaction,
                    history.origin,
                    through,
                    schemas,
                    deadline,
                )
                .await?
                {
                    return rollback_conflict(pending.transaction, deadline).await;
                }
                Ok(LedgerPreparation::Ready(pending))
            }
            prior => Ok(prior),
        }
    }

    pub async fn prepare_scoped_nullable_column(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        witness: &AbsentColumnWitness,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        if !expected.schemas.contains(&witness.relation.schema)
            || !expected.absent_relations.is_empty()
            || !matches!(original.key, LedgerRecordKey::Effect { .. })
        {
            return Err(invalid());
        }
        match self
            .prepare_mutation(original, Some(expected), None, true, false, deadline)
            .await?
        {
            LedgerPreparation::Ready(mut pending) => {
                if reverse_table::lock_absent_column(
                    &mut pending.transaction.transaction,
                    witness,
                    deadline,
                )
                .await?
                {
                    pending.column_guard = Some((witness.clone(), false));
                    Ok(LedgerPreparation::Ready(pending))
                } else {
                    rollback_conflict(pending.transaction, deadline).await
                }
            }
            prior => Ok(prior),
        }
    }

    pub async fn prepare_scope_transition(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        previous: Option<&super::ScopeAdmission>,
        next: &super::ScopeAdmission,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        if !matches!(original.key, LedgerRecordKey::Effect { .. })
            || expected.context.project_id.as_str() != next.project_id.0
            || expected.context.scope_id.as_str() != next.scope_id.0
            || expected.context.graph_id.is_some()
            || !expected.absent_relations.is_empty()
            || expected.schemas != next.schemas
            || migra_contracts::raw_core::artifact(&next.extent)
                .ok()
                .as_ref()
                != Some(expected.scope)
        {
            return Err(invalid());
        }
        let codec = expected.codec;
        match self
            .prepare_mutation(original, Some(expected), None, false, true, deadline)
            .await?
        {
            LedgerPreparation::Ready(mut pending) => {
                let AuthorityMetadataObservation::Found(metadata) =
                    pending.transaction.observe_metadata(deadline).await?
                else {
                    return Err(invalid());
                };
                let bootstrap = codec.restore_bootstrap(&metadata).map_err(|_| invalid())?;
                let current = super::scope_admission::read(
                    &mut pending.transaction.transaction,
                    None,
                    deadline,
                )
                .await?;
                let Some(revision) = current.transition(&bootstrap, previous, next) else {
                    return rollback_conflict(pending.transaction, deadline).await;
                };
                if !super::scope_admission::confirm_removal(
                    &mut pending.transaction.transaction,
                    previous,
                    next,
                    metadata.revision,
                    deadline,
                )
                .await?
                {
                    return rollback_conflict(pending.transaction, deadline).await;
                }
                super::scope_admission::write(
                    &mut pending.transaction.transaction,
                    next,
                    revision,
                    deadline,
                )
                .await?;
                pending.metadata_only = true;
                pending.footprint.prove_scope_metadata(previous);
                Ok(LedgerPreparation::Ready(pending))
            }
            prior => Ok(prior),
        }
    }

    pub async fn prepare_scoped_restore(
        &mut self,
        original: LedgerMutation,
        expected: ScopedLedgerTarget<'_>,
        restore: &crate::restore::TableRestore,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        let table = restore.table();
        if !matches!(original.key, LedgerRecordKey::Effect { .. })
            || !expected
                .schemas
                .iter()
                .any(|name| name == table.schema.as_str())
            || !matches!(expected.absent_relations, [(schema, name)]
                if schema == table.schema.as_str() && name == table.name.as_str())
        {
            return Err(invalid());
        }
        match self
            .prepare_mutation(original, Some(expected), None, false, false, deadline)
            .await?
        {
            LedgerPreparation::Ready(mut pending) => {
                pending.table_restore = Some((restore.fingerprint()?, false));
                Ok(LedgerPreparation::Ready(pending))
            }
            prior => Ok(prior),
        }
    }

    async fn prepare_mutation(
        &mut self,
        original: LedgerMutation,
        expected: Option<ScopedLedgerTarget<'_>>,
        reverse: Option<ReverseWitness>,
        current_catalog: bool,
        installing_scope: bool,
        deadline: Instant,
    ) -> Result<LedgerPreparation<'_>, DriverFailure> {
        original.validate()?;
        let original_pid = self.facts().backend_pid;
        let mut transaction_mode = mode(false);
        if current_catalog {
            // Check table state after the corresponding lock has been acquired.
            transaction_mode.isolation = TransactionIsolation::ReadCommitted;
        }
        let mut transaction = self.transaction(transaction_mode, deadline).await?;
        let AuthorityMetadataObservation::Found(metadata) =
            transaction.observe_metadata(deadline).await?
        else {
            return Err(invalid());
        };
        if metadata.bootstrap.physical_target_id != original.authority.physical_target_id
            || metadata.bootstrap.target_incarnation != original.authority.target_incarnation
        {
            return rollback_conflict(transaction, deadline).await;
        }
        if let Some(expected) = &expected
            && !scoped_authority_matches(
                &mut transaction.transaction,
                original_pid,
                &metadata,
                &original.authority,
                expected,
                installing_scope,
                deadline,
            )
            .await?
        {
            return rollback_conflict(transaction, deadline).await;
        }
        if let Some(journal) =
            read_journal(&mut transaction.transaction, &original.request_id, deadline).await?
        {
            if !journal.matches(&original) {
                return rollback_conflict(transaction, deadline).await;
            }
            // Replays use the retained result before current revision checks.
            // A later writer cannot replace this original result with its row.
            let receipt = journal.receipt(original.key);
            transaction.commit(deadline).await.map_err(end_error)?;
            return Ok(LedgerPreparation::Original(receipt));
        }
        if metadata.revision != original.expected_authority_revision {
            return rollback_conflict(transaction, deadline).await;
        }
        if let Some(expected) = &expected
            && !relations_absent(
                &mut transaction.transaction,
                expected.absent_relations,
                deadline,
            )
            .await?
        {
            return rollback_conflict(transaction, deadline).await;
        }
        let statement = transaction
            .transaction
            .prepare(READ_RECORD, &[Type::TEXT, Type::TEXT, Type::TEXT], deadline)
            .await?;
        let (namespace, left, right) = original.key.parts();
        let reply = transaction
            .transaction
            .query(
                &statement,
                &[&namespace, &left, &right],
                READ_LIMITS,
                deadline,
            )
            .await?;
        let current = current_record(reply.into_rows())?;
        if current.as_ref().map(|(revision, _)| *revision) != original.expected_record_revision {
            return rollback_conflict(transaction, deadline).await;
        }
        let footprint = match (&expected, &original.key) {
            (Some(scope), LedgerRecordKey::Effect { .. }) => {
                Footprint::Scoped(scope.schemas.to_vec())
            }
            _ => Footprint::Unknown,
        };
        Ok(LedgerPreparation::Ready(Box::new(PreparedLedgerMutation {
            transaction,
            original,
            execution_failure: None,
            schema_reverse: reverse.map(|witness| (witness, false)),
            metadata_only: false,
            column_guard: None,
            bootstrap_table: None,
            table_restore: None,
            sql_file: None,
            footprint,
        })))
    }
}

fn end_error(error: TransactionEndFailure) -> DriverFailure {
    match error {
        TransactionEndFailure::NotSent { failure, .. }
        | TransactionEndFailure::Rejected { failure, .. }
        | TransactionEndFailure::Unknown { failure, .. } => failure,
    }
}

async fn rollback_conflict(
    transaction: GuardedTransaction<'_>,
    deadline: Instant,
) -> Result<LedgerPreparation<'_>, DriverFailure> {
    transaction.rollback(deadline).await.map_err(end_error)?;
    Ok(LedgerPreparation::Conflict)
}
impl PreparedLedgerMutation<'_> {
    pub fn original(&self) -> &LedgerMutation {
        &self.original
    }

    /// Execute the original pair under one authority CAS. The reverse witness
    /// describes the final table, and both statements share the effect receipt.
    pub async fn execute_atomic_table_pair(
        &mut self,
        statements: [&GeneratedStatement; 2],
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        if let Some(error) = &self.execution_failure {
            return Err(error.clone());
        }
        let result = async {
            let [first, second] = statements;
            let table = crate::sql::atomic_table_creation(first, second).ok_or_else(invalid)?;
            if self.schema_reverse.is_some()
                || self.metadata_only
                || self.table_restore.is_some()
                || self.sql_file.is_some()
                || self.column_guard.is_some()
                || self.bootstrap_table.is_some()
                || !matches!(self.original.key, LedgerRecordKey::Effect { .. })
            {
                return Err(invalid());
            }
            self.footprint
                .admit_statement(&mut self.transaction.transaction, first, deadline)
                .await?;
            // This evidence covers both statements only while they are scoped,
            // address the same table and can run without DDL event hooks.
            if !matches!(self.footprint, Footprint::Proven(_)) {
                return Err(invalid());
            }
            self.transaction.execute_schema(first, deadline).await?;
            self.transaction.execute_schema(second, deadline).await?;
            self.remember_schema_witness(
                table.schema.as_str(),
                table.name.as_str(),
                None,
                true,
                deadline,
            )
            .await
        }
        .await;
        if let Err(error) = &result {
            self.execution_failure = Some(error.clone());
        }
        result
    }

    pub async fn execute_schema(
        &mut self,
        statement: &GeneratedStatement,
        deadline: Instant,
    ) -> Result<StatementReply, DriverFailure> {
        if let Some(failure) = &self.execution_failure {
            return Err(failure.clone());
        }
        if self.schema_reverse.is_some() || self.metadata_only || self.table_restore.is_some()
            || self.sql_file.is_some()
            || self.bootstrap_table.as_ref().is_some_and(|(sql, executed)| *executed || sql != statement.sql())
            || self.column_guard.as_ref().is_some_and(|(proof, executed)| *executed ||
                !matches!(statement.command(), crate::sql::SchemaCommand::AddNullableColumn(change)
                    if change.table.schema.as_str() == proof.relation.schema && change.table.name.as_str() == proof.relation.table
                        && change.column.name.as_str() == proof.column)) {
            let error = failure(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            );
            self.execution_failure = Some(error.clone());
            return Err(error);
        }
        if let Err(error) = self
            .footprint
            .admit_statement(&mut self.transaction.transaction, statement, deadline)
            .await
        {
            self.execution_failure = Some(error.clone());
            return Err(error);
        }
        let bootstrap = self.bootstrap_table.is_some();
        if bootstrap && !matches!(self.footprint, Footprint::Proven(_)) {
            let error = invalid();
            self.execution_failure = Some(error.clone());
            return Err(error);
        }
        let result = self.transaction.execute_schema(statement, deadline).await;
        if let Err(failure) = &result {
            self.execution_failure = Some(failure.clone());
        } else if let Some((_, executed)) = &mut self.column_guard {
            *executed = true;
        } else if let Some((_, executed)) = &mut self.bootstrap_table {
            *executed = true;
        }
        if result.is_ok() && matches!(self.original.key, LedgerRecordKey::Effect { .. }) {
            use crate::sql::SchemaCommand;
            match statement.command() {
                SchemaCommand::CreateTable(creation) => {
                    self.remember_schema_witness(
                        creation.table.schema.as_str(),
                        creation.table.name.as_str(),
                        None,
                        bootstrap,
                        deadline,
                    )
                    .await?
                }
                SchemaCommand::AddNullableColumn(addition) => {
                    self.remember_schema_witness(
                        addition.table.schema.as_str(),
                        addition.table.name.as_str(),
                        Some(addition.column.name.as_str()),
                        false,
                        deadline,
                    )
                    .await?
                }
                _ => {}
            }
        }
        result
    }

    pub async fn restore_table(
        &mut self,
        restore: &crate::restore::TableRestore,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        if let Some(error) = &self.execution_failure {
            return Err(error.clone());
        }
        let fingerprint = restore.fingerprint();
        if !matches!((&self.table_restore, fingerprint), (Some((expected, false)), Ok(actual)) if expected == &actual)
        {
            let error = invalid();
            self.execution_failure = Some(error.clone());
            return Err(error);
        }
        let result = restore
            .install(&mut self.transaction.transaction, deadline)
            .await;
        if let Err(error) = &result {
            self.execution_failure = Some(error.clone());
        } else if let Some((_, installed)) = &mut self.table_restore {
            *installed = true;
        }
        result
    }
    /// Commits `evidence` with this change.
    pub async fn keep_evidence(
        &mut self,
        evidence: &RunEvidence,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        if let Some(error) = &self.execution_failure {
            return Err(error.clone());
        }
        let result =
            super::evidence::keep(&mut self.transaction.transaction, evidence, deadline).await;
        if let Err(error) = &result {
            self.execution_failure = Some(error.clone());
        }
        result
    }
    async fn write(&mut self, deadline: Instant) -> Result<(), DriverFailure> {
        let request = &self.original;
        let (namespace, left, right) = request.key.parts();
        let record = request.record.as_slice();
        let expected_record = request.expected_record_revision.unwrap_or(0);
        let statement = self
            .transaction
            .transaction
            .prepare(
                if expected_record == 0 {
                    INSERT_RECORD
                } else {
                    UPDATE_RECORD
                },
                if expected_record == 0 {
                    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BYTEA]
                } else {
                    &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BYTEA, Type::INT8]
                },
                deadline,
            )
            .await?;
        let mut parameters: Vec<&(dyn ToSql + Sync)> = vec![&namespace, &left, &right, &record];
        if expected_record != 0 {
            parameters.push(&expected_record);
        }
        if self
            .transaction
            .transaction
            .execute(&statement, &parameters, deadline)
            .await?
            .affected_rows
            != 1
        {
            return Err(invalid());
        }
        let statement = self
            .transaction
            .transaction
            .prepare(ADVANCE, &[Type::INT8, Type::TEXT, Type::TEXT], deadline)
            .await?;
        let physical = request.authority.physical_target_id.as_str();
        let incarnation = request.authority.target_incarnation.as_str();
        if self
            .transaction
            .transaction
            .execute(
                &statement,
                &[
                    &request.expected_authority_revision,
                    &physical,
                    &incarnation,
                ],
                deadline,
            )
            .await?
            .affected_rows
            != 1
        {
            return Err(invalid());
        }
        let statement = self
            .transaction
            .transaction
            .prepare(
                JOURNAL,
                &[
                    Type::TEXT,
                    Type::TEXT,
                    Type::TEXT,
                    Type::TEXT,
                    Type::INT8,
                    Type::INT8,
                    Type::TEXT,
                    Type::BYTEA,
                    Type::BYTEA,
                    Type::INT8,
                    Type::INT8,
                ],
                deadline,
            )
            .await?;
        let request_id = request.request_id.as_str();
        let domain = request.meaning_digest.domain().as_str();
        let hash: &[u8] = request.meaning_digest.bytes();
        let result_record = expected_record + 1;
        let result_authority = request.expected_authority_revision + 1;
        if self
            .transaction
            .transaction
            .execute(
                &statement,
                &[
                    &request_id,
                    &namespace,
                    &left,
                    &right,
                    &expected_record,
                    &request.expected_authority_revision,
                    &domain,
                    &hash,
                    &record,
                    &result_record,
                    &result_authority,
                ],
                deadline,
            )
            .await?
            .affected_rows
            != 1
        {
            return Err(invalid());
        }
        self.footprint
            .write(
                &mut self.transaction.transaction,
                result_authority,
                deadline,
            )
            .await?;
        if let Some(file) = &self.sql_file {
            file.write(
                &mut self.transaction.transaction,
                result_authority,
                deadline,
            )
            .await?;
        }
        Ok(())
    }
    pub async fn commit(mut self: Box<Self>, deadline: Instant) -> LedgerWriteOutcome {
        let failure = match self.execution_failure.take() {
            Some(error) => Some(error),
            None if matches!(self.schema_reverse, Some((_, false)))
                || matches!(self.column_guard, Some((_, false)))
                || matches!(self.bootstrap_table, Some((_, false)))
                || matches!(self.table_restore, Some((_, false)))
                || self.sql_file.as_ref().is_some_and(|file| !file.finished()) =>
            {
                Some(failure(
                    DriverFailureCode::InvalidConfiguration,
                    DriverStage::BeforeRequest,
                ))
            }
            None => self.write(deadline).await.err(),
        };
        if let Some(failure) = failure {
            let rollback_failure = self.transaction.rollback(deadline).await.err();
            return LedgerWriteOutcome::NotCommitted {
                original: self.original,
                failure: BootstrapFailure::Driver(failure),
                rollback_failure,
            };
        }
        match self.transaction.commit(deadline).await {
            Ok(_) => LedgerWriteOutcome::Committed(LedgerRecordReceipt {
                key: self.original.key,
                record_revision: self.original.expected_record_revision.unwrap_or(0) + 1,
                authority_revision: self.original.expected_authority_revision + 1,
                record: self.original.record,
            }),
            Err(error @ TransactionEndFailure::Unknown { .. }) => LedgerWriteOutcome::Unknown {
                original: self.original,
                failure: BootstrapFailure::Finalization(error),
            },
            Err(error) => LedgerWriteOutcome::NotCommitted {
                original: self.original,
                failure: BootstrapFailure::Finalization(error),
                rollback_failure: None,
            },
        }
    }
    pub async fn rollback(
        self: Box<Self>,
        deadline: Instant,
    ) -> Result<TransactionEndReply, TransactionEndFailure> {
        self.transaction.rollback(deadline).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> LedgerMutation {
        let scalar = StandardScalars;
        LedgerMutation {
            request_id: scalar.identity("original".into()).unwrap(),
            meaning_digest: scalar
                .digest(
                    scalar.name("exact-meaning".into()).unwrap(),
                    DigestAlgorithm::Sha256,
                    [7; 32],
                )
                .unwrap(),
            authority: AuthorityIdentity {
                physical_target_id: scalar.identity("physical".into()).unwrap(),
                target_incarnation: scalar.identity("incarnation".into()).unwrap(),
            },
            expected_authority_revision: 9,
            key: LedgerRecordKey::Effect {
                run_id: scalar.identity("run".into()).unwrap(),
                effect_id: scalar.identity("effect".into()).unwrap(),
            },
            expected_record_revision: Some(3),
            record: vec![1, 2, 3],
        }
    }
    fn row() -> Vec<QueryValue> {
        vec![
            QueryValue::Text("effect".into()),
            QueryValue::Text("run".into()),
            QueryValue::Text("effect".into()),
            QueryValue::Int64(3),
            QueryValue::Int64(9),
            QueryValue::Text("exact-meaning".into()),
            QueryValue::Bytes(vec![7; 32]),
            QueryValue::Bytes(vec![1, 2, 3]),
            QueryValue::Int64(4),
            QueryValue::Int64(10),
        ]
    }
    #[test]
    fn original_result_replay_compares_the_complete_frozen_request() {
        let journal = Journal::decode(vec![row()]).unwrap().unwrap();
        let original = request();
        assert!(journal.matches(&original));
        let mut changed = original.clone();
        changed.record.push(4);
        assert!(!journal.matches(&changed));
        let mut changed = original.clone();
        changed.expected_record_revision = None;
        assert!(!journal.matches(&changed));
        let mut changed = original.clone();
        changed.expected_authority_revision += 1;
        assert!(!journal.matches(&changed));
        let mut changed = original.clone();
        changed.key = LedgerRecordKey::Run {
            run_id: StandardScalars.identity("run".into()).unwrap(),
        };
        assert!(!journal.matches(&changed));
        let mut changed = original;
        changed.meaning_digest = StandardScalars
            .digest(
                StandardScalars.name("other-domain".into()).unwrap(),
                DigestAlgorithm::Sha256,
                [7; 32],
            )
            .unwrap();
        assert!(!journal.matches(&changed));
        assert_eq!(journal.result_record, 4);
        assert_eq!(journal.result_authority, 10);
    }
    #[test]
    fn invalid_receipts_do_not_become_missing_original_requests() {
        assert!(Journal::decode(vec![]).unwrap().is_none());
        for (index, value) in [
            (3, QueryValue::Int64(-1)),
            (4, QueryValue::Int64(i64::MAX)),
            (6, QueryValue::Bytes(vec![7; 31])),
            (7, QueryValue::Bytes(vec![])),
            (8, QueryValue::Int64(5)),
            (9, QueryValue::Int64(11)),
        ] {
            let mut values = row();
            values[index] = value;
            assert!(Journal::decode(vec![values]).is_err());
        }
        assert!(Journal::decode(vec![row(), row()]).is_err());
        assert!(
            current_record(vec![vec![QueryValue::Int64(0), QueryValue::Bytes(vec![1])]]).is_err()
        );
    }
    #[test]
    fn exhausted_revisions_and_empty_outputs_are_rejected_before_preparation() {
        let original = request();
        original.validate().unwrap();
        let mut changed = original.clone();
        changed.expected_authority_revision = i64::MAX;
        assert!(changed.validate().is_err());
        let mut changed = original.clone();
        changed.expected_record_revision = Some(0);
        assert!(changed.validate().is_err());
        let mut changed = original;
        changed.record.clear();
        assert!(changed.validate().is_err());
    }
}
