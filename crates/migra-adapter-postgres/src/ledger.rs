//! Fixed `_migra` metadata I/O on the original database guard. Opaque record
//! bytes must be admitted by the owning fixed bootstrap codec before use; these
//! storage observations do not authenticate physical identity or authorization.
use crate::{
    driver::*,
    guard::{DatabaseGuard, GuardedTransaction},
    observation::{physical_identity, scope_matches},
};
use migra_app::execution::{
    Digest, DigestAlgorithm, IncarnationId, PhysicalTargetId, RequestId, ScalarSemantics,
    StandardScalars,
};
use migra_app::foundation::PortError;
use std::{future::Future, time::Instant};
use tokio_postgres::types::{ToSql, Type};
mod evidence;
mod outside;
mod records;
pub(crate) mod scope_admission;
mod scope_history;
pub use evidence::{CommittedRuns, RecordedRun, RunEvidence};
pub use records::*;
pub use scope_admission::{ScopeAdmission, ScopeTransitionObservation};

const RECORD_LIMIT: usize = 1024 * 1024;
const READ_LIMITS: QueryLimits = QueryLimits {
    rows: 1,
    cell_bytes: RECORD_LIMIT,
    total_bytes: RECORD_LIMIT + 16384,
};
const PRESENCE: &str = "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = '_migra'), EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON c.relnamespace = n.oid WHERE n.nspname = '_migra' AND c.relname = 'authority' AND c.relkind = 'r')";
const READ: &str = "SELECT format_revision, revision, physical_target_id, target_incarnation, bootstrap_request, meaning_domain, meaning_sha256, bootstrap_record FROM \"_migra\".\"authority\" WHERE singleton";
const CREATE: &[&str] = &[
    "CREATE SCHEMA \"_migra\"",
    "REVOKE ALL ON SCHEMA \"_migra\" FROM PUBLIC",
    "CREATE TABLE \"_migra\".\"authority\" (singleton pg_catalog.bool PRIMARY KEY CHECK (singleton), format_revision pg_catalog.int4 NOT NULL CHECK (format_revision = 1), revision pg_catalog.int8 NOT NULL CHECK (revision > 0), physical_target_id pg_catalog.text NOT NULL CHECK (pg_catalog.octet_length(physical_target_id) BETWEEN 1 AND 1024), target_incarnation pg_catalog.text NOT NULL CHECK (pg_catalog.octet_length(target_incarnation) BETWEEN 1 AND 1024), bootstrap_request pg_catalog.text NOT NULL UNIQUE CHECK (pg_catalog.octet_length(bootstrap_request) BETWEEN 1 AND 1024), meaning_domain pg_catalog.text NOT NULL CHECK (pg_catalog.octet_length(meaning_domain) BETWEEN 1 AND 4096), meaning_sha256 pg_catalog.bytea NOT NULL CHECK (pg_catalog.octet_length(meaning_sha256) = 32), bootstrap_record pg_catalog.bytea NOT NULL CHECK (pg_catalog.octet_length(bootstrap_record) BETWEEN 1 AND 1048576))",
    "REVOKE ALL ON TABLE \"_migra\".\"authority\" FROM PUBLIC",
    "CREATE TABLE \"_migra\".\"records\" (namespace pg_catalog.text NOT NULL CHECK (namespace IN ('admission', 'reservation', 'run', 'effect')), id_left pg_catalog.text NOT NULL, id_right pg_catalog.text NOT NULL, revision pg_catalog.int8 NOT NULL CHECK (revision > 0), record pg_catalog.bytea NOT NULL CHECK (pg_catalog.octet_length(record) BETWEEN 1 AND 1048576), PRIMARY KEY (namespace, id_left, id_right))",
    "CREATE TABLE \"_migra\".\"journal\" (request_id pg_catalog.text PRIMARY KEY, namespace pg_catalog.text NOT NULL, id_left pg_catalog.text NOT NULL, id_right pg_catalog.text NOT NULL, expected_record_revision pg_catalog.int8 NOT NULL CHECK (expected_record_revision >= 0), expected_authority_revision pg_catalog.int8 NOT NULL CHECK (expected_authority_revision > 0), meaning_domain pg_catalog.text NOT NULL, meaning_sha256 pg_catalog.bytea NOT NULL CHECK (pg_catalog.octet_length(meaning_sha256) = 32), record pg_catalog.bytea NOT NULL CHECK (pg_catalog.octet_length(record) BETWEEN 1 AND 1048576), result_record_revision pg_catalog.int8 NOT NULL CHECK (result_record_revision > 0), result_authority_revision pg_catalog.int8 NOT NULL CHECK (result_authority_revision > 0))",
    "REVOKE ALL ON TABLE \"_migra\".\"records\", \"_migra\".\"journal\" FROM PUBLIC",
];
const INSERT: &str = "INSERT INTO \"_migra\".\"authority\" (singleton, format_revision, revision, physical_target_id, target_incarnation, bootstrap_request, meaning_domain, meaning_sha256, bootstrap_record) VALUES (true, 1, 1, $1, $2, $3, $4, $5, $6)";

/// No Debug/serialization: the original codec-owned record is retained exactly.
#[derive(Clone, Eq, PartialEq)]
pub struct BootstrapMetadata {
    pub physical_target_id: PhysicalTargetId,
    pub target_incarnation: IncarnationId,
    pub request_id: RequestId,
    pub meaning_digest: Digest,
    pub record: Vec<u8>,
}
impl BootstrapMetadata {
    fn validate(&self) -> Result<(), DriverFailure> {
        if self.physical_target_id.as_str().len() > 1024
            || self.target_incarnation.as_str().len() > 1024
            || self.request_id.as_str().len() > 1024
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
pub struct AuthorityMetadata {
    pub revision: i64,
    pub bootstrap: BootstrapMetadata,
}
pub enum AuthorityMetadataObservation {
    AbsentNamespace,
    OccupiedNamespace,
    Found(AuthorityMetadata),
}
pub enum BootstrapFailure {
    Driver(DriverFailure),
    Finalization(TransactionEndFailure),
}
pub struct BootstrapDestination<'a> {
    pub endpoint: &'a Endpoint,
    pub required_schemas: &'a [String],
    pub mode: BootstrapMode,
    /// Adoption premise compared under the guard before any write.
    pub adoption: Option<&'a crate::history::AdoptionExpectation>,
    /// Committed with the authority.
    pub evidence: Option<&'a RunEvidence>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapMode {
    Create,
    Recover,
}
pub enum AuthorityBootstrapOutcome {
    Created(AuthorityMetadata),
    Existing(AuthorityMetadata),
    /// An existing namespace/record is preserved; no IF NOT EXISTS adoption.
    Conflict,
    IdentityMismatch,
    ScopeMismatch,
    /// The business schema or a named ledger differs from the adoption plan.
    /// Nothing was written.
    AdoptionDrift,
    AuthorityMissing,
    Rejected(PortError),
    /// No bootstrap metadata write was attempted. This is not a statement about
    /// unrelated or previous requests, physical target identity or other effects.
    NotSent {
        original: BootstrapMetadata,
        failure: BootstrapFailure,
    },
    Unknown {
        original: BootstrapMetadata,
        failure: BootstrapFailure,
    },
}
fn failure(code: DriverFailureCode, stage: DriverStage) -> DriverFailure {
    DriverFailure {
        code,
        stage,
        sqlstate: None,
    }
}
fn invalid() -> DriverFailure {
    failure(DriverFailureCode::InvalidReply, DriverStage::Executing)
}
fn mode(read_only: bool) -> TransactionMode {
    TransactionMode {
        isolation: TransactionIsolation::Serializable,
        read_only,
        deferrable: false,
    }
}
fn presence(rows: &[Vec<QueryValue>]) -> Result<(bool, bool), DriverFailure> {
    match rows {
        [row] => match row.as_slice() {
            [QueryValue::Boolean(namespace), QueryValue::Boolean(table)]
                if *namespace || !*table =>
            {
                Ok((*namespace, *table))
            }
            _ => Err(invalid()),
        },
        _ => Err(invalid()),
    }
}
fn decode(rows: Vec<Vec<QueryValue>>) -> Result<AuthorityMetadata, DriverFailure> {
    if rows.len() != 1 {
        return Err(invalid());
    }
    let mut values = rows.into_iter().next().expect("one row").into_iter();
    let Some(QueryValue::Int32(1)) = values.next() else {
        return Err(invalid());
    };
    let Some(QueryValue::Int64(revision)) = values.next() else {
        return Err(invalid());
    };
    if revision <= 0 {
        return Err(invalid());
    }
    let text = |value| match value {
        Some(QueryValue::Text(value)) => Ok(value),
        _ => Err(invalid()),
    };
    let physical = text(values.next())?;
    let incarnation = text(values.next())?;
    let request = text(values.next())?;
    let domain = text(values.next())?;
    let Some(QueryValue::Bytes(hash)) = values.next() else {
        return Err(invalid());
    };
    let Some(QueryValue::Bytes(record)) = values.next() else {
        return Err(invalid());
    };
    if values.next().is_some() {
        return Err(invalid());
    }
    let hash: [u8; 32] = hash.try_into().map_err(|_| invalid())?;
    let scalar = StandardScalars;
    let bootstrap = BootstrapMetadata {
        physical_target_id: scalar.identity(physical).map_err(|_| invalid())?,
        target_incarnation: scalar.identity(incarnation).map_err(|_| invalid())?,
        request_id: scalar.identity(request).map_err(|_| invalid())?,
        meaning_digest: scalar
            .digest(
                scalar.name(domain).map_err(|_| invalid())?,
                DigestAlgorithm::Sha256,
                hash,
            )
            .map_err(|_| invalid())?,
        record,
    };
    bootstrap.validate().map_err(|_| invalid())?;
    Ok(AuthorityMetadata {
        revision,
        bootstrap,
    })
}
impl GuardedTransaction<'_> {
    async fn observe_metadata(
        &mut self,
        deadline: Instant,
    ) -> Result<AuthorityMetadataObservation, DriverFailure> {
        observe_metadata(&mut self.transaction, deadline).await
    }
    async fn create_metadata(
        &mut self,
        original: &BootstrapMetadata,
        deadline: Instant,
    ) -> Result<AuthorityMetadata, DriverFailure> {
        for sql in CREATE {
            let statement = self.transaction.prepare(sql, &[], deadline).await?;
            self.transaction.execute(&statement, &[], deadline).await?;
        }
        let statement = self
            .transaction
            .prepare(
                INSERT,
                &[
                    Type::TEXT,
                    Type::TEXT,
                    Type::TEXT,
                    Type::TEXT,
                    Type::BYTEA,
                    Type::BYTEA,
                ],
                deadline,
            )
            .await?;
        let physical = original.physical_target_id.as_str();
        let incarnation = original.target_incarnation.as_str();
        let request = original.request_id.as_str();
        let domain = original.meaning_digest.domain().as_str();
        let hash: &[u8] = original.meaning_digest.bytes();
        let record = original.record.as_slice();
        let parameters: &[&(dyn ToSql + Sync)] =
            &[&physical, &incarnation, &request, &domain, &hash, &record];
        if self
            .transaction
            .execute(&statement, parameters, deadline)
            .await?
            .affected_rows
            != 1
        {
            return Err(invalid());
        }
        match self.observe_metadata(deadline).await? {
            AuthorityMetadataObservation::Found(metadata)
                if metadata.revision == 1 && metadata.bootstrap == *original =>
            {
                Ok(metadata)
            }
            _ => Err(invalid()),
        }
    }
}
pub(crate) async fn observe_metadata(
    transaction: &mut PgTransaction<'_>,
    deadline: Instant,
) -> Result<AuthorityMetadataObservation, DriverFailure> {
    let statement = transaction.prepare(PRESENCE, &[], deadline).await?;
    let reply = transaction
        .query(&statement, &[], READ_LIMITS, deadline)
        .await?;
    match presence(reply.rows())? {
        (false, false) => Ok(AuthorityMetadataObservation::AbsentNamespace),
        (true, false) => Ok(AuthorityMetadataObservation::OccupiedNamespace),
        (true, true) => {
            let statement = transaction.prepare(READ, &[], deadline).await?;
            let reply = transaction
                .query(&statement, &[], READ_LIMITS, deadline)
                .await?;
            Ok(AuthorityMetadataObservation::Found(decode(
                reply.into_rows(),
            )?))
        }
        _ => Err(invalid()),
    }
}
impl PgSession {
    /// Independent read-only snapshot; it does not acquire/release the writer
    /// lock, so observing an active original run does not wait for its guard.
    pub async fn read_authority_metadata(
        &mut self,
        deadline: Instant,
    ) -> Result<AuthorityMetadataObservation, BootstrapFailure> {
        let mut transaction = self
            .transaction(mode(true), deadline)
            .await
            .map_err(BootstrapFailure::Driver)?;
        let observed = observe_metadata(&mut transaction, deadline)
            .await
            .map_err(BootstrapFailure::Driver)?;
        transaction
            .commit(deadline)
            .await
            .map_err(BootstrapFailure::Finalization)?;
        Ok(observed)
    }
}
impl DatabaseGuard {
    /// Read-only guarded storage observation. No namespace/table is created and
    /// no missing authority is silently initialized by this query.
    pub async fn read_authority_metadata(
        &mut self,
        deadline: Instant,
    ) -> Result<AuthorityMetadataObservation, BootstrapFailure> {
        let mut transaction = self
            .transaction(mode(true), deadline)
            .await
            .map_err(BootstrapFailure::Driver)?;
        let observed = transaction
            .observe_metadata(deadline)
            .await
            .map_err(BootstrapFailure::Driver)?;
        transaction
            .commit(deadline)
            .await
            .map_err(BootstrapFailure::Finalization)?;
        Ok(observed)
    }
    /// The owning app authenticates the fixed record, absent precondition and
    /// permission. This transaction verifies its expected physical database
    /// again before reading an original receipt or creating authority.
    pub async fn bootstrap_authority_metadata(
        &mut self,
        destination: BootstrapDestination<'_>,
        original: BootstrapMetadata,
        authorize_creation: impl Future<Output = Result<(), PortError>>,
        deadline: Instant,
    ) -> AuthorityBootstrapOutcome {
        if let Err(error) = original.validate() {
            return AuthorityBootstrapOutcome::NotSent {
                original,
                failure: BootstrapFailure::Driver(error),
            };
        }
        let original_pid = self.facts().backend_pid;
        let mut transaction = match self.transaction(mode(false), deadline).await {
            Ok(value) => value,
            Err(error) => {
                return AuthorityBootstrapOutcome::NotSent {
                    original,
                    failure: BootstrapFailure::Driver(error),
                };
            }
        };
        match physical_identity(
            &mut transaction.transaction,
            destination.endpoint,
            original_pid,
            deadline,
        )
        .await
        {
            Ok(observed) if observed == original.physical_target_id => {}
            Ok(_) => {
                // No write has been sent. A cleanup failure poisons this
                // connection without changing the rejection's effect state.
                let _ = transaction.rollback(deadline).await;
                return AuthorityBootstrapOutcome::IdentityMismatch;
            }
            Err(error) => {
                return AuthorityBootstrapOutcome::NotSent {
                    original,
                    failure: BootstrapFailure::Driver(error),
                };
            }
        }
        match transaction.observe_metadata(deadline).await {
            Ok(AuthorityMetadataObservation::Found(metadata)) if metadata.bootstrap == original => {
                return match transaction.commit(deadline).await {
                    Ok(_) => AuthorityBootstrapOutcome::Existing(metadata),
                    Err(error) => AuthorityBootstrapOutcome::NotSent {
                        original,
                        failure: BootstrapFailure::Finalization(error),
                    },
                };
            }
            Ok(
                AuthorityMetadataObservation::Found(_)
                | AuthorityMetadataObservation::OccupiedNamespace,
            ) => return AuthorityBootstrapOutcome::Conflict,
            Ok(AuthorityMetadataObservation::AbsentNamespace) => {}
            Err(error) => {
                return AuthorityBootstrapOutcome::NotSent {
                    original,
                    failure: BootstrapFailure::Driver(error),
                };
            }
        }
        if destination.mode == BootstrapMode::Recover {
            let _ = transaction.rollback(deadline).await;
            return AuthorityBootstrapOutcome::AuthorityMissing;
        }
        match scope_matches(
            &mut transaction.transaction,
            destination.required_schemas,
            deadline,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                let _ = transaction.rollback(deadline).await;
                return AuthorityBootstrapOutcome::ScopeMismatch;
            }
            Err(error) => {
                return AuthorityBootstrapOutcome::NotSent {
                    original,
                    failure: BootstrapFailure::Driver(error),
                };
            }
        }
        if let Some(expected) = destination.adoption {
            match crate::history::unchanged(
                &mut transaction.transaction,
                destination.required_schemas,
                expected,
                deadline,
            )
            .await
            {
                Ok(true) => {}
                Ok(false) => {
                    let _ = transaction.rollback(deadline).await;
                    return AuthorityBootstrapOutcome::AdoptionDrift;
                }
                Err(error) => {
                    return AuthorityBootstrapOutcome::NotSent {
                        original,
                        failure: BootstrapFailure::Driver(error),
                    };
                }
            }
        }
        if let Err(error) = authorize_creation.await {
            let _ = transaction.rollback(deadline).await;
            return AuthorityBootstrapOutcome::Rejected(error);
        }
        let metadata = match transaction.create_metadata(&original, deadline).await {
            Ok(metadata) => metadata,
            Err(error) => {
                return AuthorityBootstrapOutcome::Unknown {
                    original,
                    failure: BootstrapFailure::Driver(error),
                };
            }
        };
        if let Err(error) = scope_admission::seed(
            &mut transaction.transaction,
            destination.required_schemas,
            deadline,
        )
        .await
        {
            return AuthorityBootstrapOutcome::Unknown {
                original,
                failure: BootstrapFailure::Driver(error),
            };
        }
        if let Some(evidence) = destination.evidence
            && let Err(error) =
                evidence::keep(&mut transaction.transaction, evidence, deadline).await
        {
            return AuthorityBootstrapOutcome::Unknown {
                original,
                failure: BootstrapFailure::Driver(error),
            };
        }
        match transaction.commit(deadline).await {
            Ok(_) => AuthorityBootstrapOutcome::Created(metadata),
            Err(error) => AuthorityBootstrapOutcome::Unknown {
                original,
                failure: BootstrapFailure::Finalization(error),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row() -> Vec<QueryValue> {
        vec![
            QueryValue::Int32(1),
            QueryValue::Int64(1),
            QueryValue::Text("physical".into()),
            QueryValue::Text("incarnation".into()),
            QueryValue::Text("original-request".into()),
            QueryValue::Text("bootstrap-meaning".into()),
            QueryValue::Bytes(vec![7; 32]),
            QueryValue::Bytes(vec![1, 2, 3]),
        ]
    }
    #[test]
    fn exact_metadata_preserves_domain_identity_and_original_record_bytes() {
        let metadata = decode(vec![row()]).unwrap();
        assert_eq!(metadata.revision, 1);
        assert_eq!(metadata.bootstrap.request_id.as_str(), "original-request");
        assert_eq!(
            metadata.bootstrap.meaning_digest.domain().as_str(),
            "bootstrap-meaning"
        );
        assert_eq!(metadata.bootstrap.meaning_digest.bytes(), &[7; 32]);
        assert_eq!(metadata.bootstrap.record, vec![1, 2, 3]);
    }
    #[test]
    fn malformed_unsupported_or_oversized_metadata_is_not_authority_absence() {
        assert!(decode(vec![]).is_err());
        assert!(decode(vec![row(), row()]).is_err());
        for (index, value) in [
            (0, QueryValue::Int32(2)),
            (1, QueryValue::Int64(0)),
            (2, QueryValue::Text("\n".into())),
            (3, QueryValue::Null),
            (4, QueryValue::Text("x".repeat(1025))),
            (6, QueryValue::Bytes(vec![7; 31])),
            (7, QueryValue::Bytes(vec![])),
            (7, QueryValue::Bytes(vec![0; RECORD_LIMIT + 1])),
        ] {
            let mut values = row();
            values[index] = value;
            assert_eq!(
                decode(vec![values]).err().unwrap().code,
                DriverFailureCode::InvalidReply
            );
        }
    }
    #[test]
    fn namespace_presence_is_distinct_from_missing_or_foreign_authority() {
        assert_eq!(
            presence(&[vec![QueryValue::Boolean(false), QueryValue::Boolean(false)]]).unwrap(),
            (false, false)
        );
        assert_eq!(
            presence(&[vec![QueryValue::Boolean(true), QueryValue::Boolean(false)]]).unwrap(),
            (true, false)
        );
        assert!(presence(&[vec![QueryValue::Boolean(false), QueryValue::Boolean(true)]]).is_err());
        assert!(presence(&[vec![QueryValue::Null, QueryValue::Boolean(false)]]).is_err());
    }
}
