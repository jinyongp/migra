//! Read a single explicit PostgreSQL database through its original session.
use crate::{
    driver::*,
    ledger::{AuthorityMetadataObservation, observe_metadata},
    record_codec::PostgresRecordCodec,
};
use migra_app::execution::{
    AuthorityPresence, IncarnationId, PhysicalTargetId, ScalarSemantics, StandardScalars,
};
use std::time::Instant;
use tokio_postgres::types::Type;

const IDENTITY: &str = "
    SELECT system.system_identifier, db.oid::pg_catalog.int8,
           pg_catalog.current_database()::pg_catalog.text,
           session_user::pg_catalog.text, pg_catalog.pg_backend_pid()
    FROM pg_catalog.pg_control_system() AS system
    JOIN pg_catalog.pg_database AS db ON db.datname = pg_catalog.current_database()";
const SCOPE: &str = "
    SELECT count(*)::pg_catalog.int8
    FROM pg_catalog.pg_namespace
    WHERE nspname::pg_catalog.text = ANY($1::pg_catalog.text[])
      AND pg_catalog.has_schema_privilege(oid, 'USAGE')";
const LIMITS: QueryLimits = QueryLimits {
    rows: 1,
    cell_bytes: 256,
    total_bytes: 2048,
};

pub(crate) struct ObservedDatabase {
    pub physical: PhysicalTargetId,
    pub incarnation: Option<IncarnationId>,
    pub authority: AuthorityPresence,
    pub scope_matches: Option<bool>,
}

fn invalid() -> DriverFailure {
    DriverFailure {
        code: DriverFailureCode::InvalidReply,
        stage: DriverStage::Executing,
        sqlstate: None,
    }
}

fn physical(cluster_id: i64, oid: i64) -> Result<PhysicalTargetId, DriverFailure> {
    let oid = u32::try_from(oid)
        .ok()
        .filter(|oid| *oid != 0)
        .ok_or_else(invalid)?;
    if cluster_id == 0 {
        return Err(invalid());
    }
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(&cluster_id.to_be_bytes());
    bytes[8..].copy_from_slice(&oid.to_be_bytes());
    let digest =
        migra_contracts::codec::domain_digest("migra/postgresql-database-identity/1", &bytes)
            .map_err(|_| invalid())?;
    StandardScalars
        .identity(format!("postgresql:{}", &digest.0[7..]))
        .map_err(|_| invalid())
}

fn denied(error: &DriverFailure) -> bool {
    error.code == DriverFailureCode::ServerRejected && error.sqlstate.as_deref() == Some("42501")
}

fn finalize(error: TransactionEndFailure) -> DriverFailure {
    match error {
        TransactionEndFailure::NotSent { failure, .. }
        | TransactionEndFailure::Rejected { failure, .. }
        | TransactionEndFailure::Unknown { failure, .. } => failure,
    }
}

pub(crate) async fn physical_identity(
    transaction: &mut PgTransaction<'_>,
    endpoint: &Endpoint,
    original_pid: i32,
    deadline: Instant,
) -> Result<PhysicalTargetId, DriverFailure> {
    let statement = transaction.prepare(IDENTITY, &[], deadline).await?;
    let reply = transaction.query(&statement, &[], LIMITS, deadline).await?;
    let [row] = reply.rows() else {
        return Err(invalid());
    };
    let [
        QueryValue::Int64(cluster),
        QueryValue::Int64(oid),
        QueryValue::Text(database),
        QueryValue::Text(role),
        QueryValue::Int32(pid),
    ] = row.as_slice()
    else {
        return Err(invalid());
    };
    if database != &endpoint.database || role != &endpoint.user || *pid != original_pid {
        return Err(invalid());
    }
    physical(*cluster, *oid)
}

pub(crate) async fn scope_matches(
    transaction: &mut PgTransaction<'_>,
    schemas: &[String],
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    let statement = transaction
        .prepare(SCOPE, &[Type::TEXT_ARRAY], deadline)
        .await?;
    let reply = transaction
        .query(&statement, &[&schemas], LIMITS, deadline)
        .await?;
    let [row] = reply.rows() else {
        return Err(invalid());
    };
    let [QueryValue::Int64(present)] = row.as_slice() else {
        return Err(invalid());
    };
    if *present < 0 || *present as usize > schemas.len() {
        return Err(invalid());
    }
    Ok(*present as usize == schemas.len())
}

pub(crate) async fn read(
    session: &mut PgSession,
    endpoint: &Endpoint,
    scope: Option<&[String]>,
    authority_context: Option<(
        &migra_app::execution::BootstrapContext,
        &migra_app::execution::ArtifactRef,
    )>,
    codec: &PostgresRecordCodec,
    deadline: Instant,
) -> Result<ObservedDatabase, DriverFailure> {
    let original_pid = session.facts().backend_pid;
    let mut transaction = session
        .transaction(
            TransactionMode {
                isolation: TransactionIsolation::RepeatableRead,
                read_only: true,
                deferrable: false,
            },
            deadline,
        )
        .await?;
    let physical = physical_identity(&mut transaction, endpoint, original_pid, deadline).await?;
    let scope_matches = if let Some(schemas) = scope {
        Some(scope_matches(&mut transaction, schemas, deadline).await?)
    } else {
        None
    };
    let observed = observe_metadata(&mut transaction, deadline).await;
    let (authority, incarnation) = match observed {
        Ok(AuthorityMetadataObservation::AbsentNamespace) => (AuthorityPresence::Absent, None),
        Ok(AuthorityMetadataObservation::OccupiedNamespace) => (AuthorityPresence::Unknown, None),
        Ok(AuthorityMetadataObservation::Found(record)) => match codec.restore_bootstrap(&record) {
            Ok(record)
                if record.physical_target_id == physical
                    && authority_context.is_none_or(|(expected, extent)| {
                        let actual = &record.binding.context;
                        actual.project_id == expected.project_id
                            && actual.scope_id == expected.scope_id
                            && (actual.graph_id.is_none() || actual.graph_id == expected.graph_id)
                            && record.binding.target.requested_scope.as_ref() == Some(extent)
                    }) =>
            {
                (AuthorityPresence::Present, Some(record.target_incarnation))
            }
            _ => (AuthorityPresence::Unknown, None),
        },
        Err(error) if denied(&error) => (AuthorityPresence::Unknown, None),
        Err(error) => return Err(error),
    };
    transaction.rollback(deadline).await.map_err(finalize)?;
    Ok(ObservedDatabase {
        physical,
        incarnation,
        authority,
        scope_matches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_identity_binds_cluster_and_database_oid() {
        let first = physical(1234, 56).unwrap();
        assert_eq!(physical(1234, 56).unwrap(), first);
        assert_ne!(physical(1235, 56).unwrap(), first);
        assert_ne!(physical(1234, 57).unwrap(), first);
        assert!(physical(0, 56).is_err());
        assert!(physical(1234, 0).is_err());
        assert!(physical(1234, i64::from(u32::MAX) + 1).is_err());
    }
}
