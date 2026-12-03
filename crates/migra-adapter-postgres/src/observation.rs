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
const RELATION_ABSENT: &str = "
    SELECT NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace AS ns
        JOIN pg_catalog.pg_class AS rel ON rel.relnamespace = ns.oid
        WHERE ns.nspname::pg_catalog.text = $1 AND rel.relname::pg_catalog.text = $2
    ) AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace AS ns
        JOIN pg_catalog.pg_type AS ty ON ty.typnamespace = ns.oid
        WHERE ns.nspname::pg_catalog.text = $1 AND ty.typname::pg_catalog.text = $2
    )";
const LIMITS: QueryLimits = QueryLimits {
    rows: 1,
    cell_bytes: 256,
    total_bytes: 2048,
};

pub(crate) struct ObservedDatabase {
    pub physical: PhysicalTargetId,
    pub incarnation: Option<IncarnationId>,
    pub authority: AuthorityPresence,
    pub authority_revision: Option<i64>,
    pub scope_matches: Option<bool>,
    pub required_relations_absent: bool,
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

pub(crate) async fn relations_absent(
    transaction: &mut PgTransaction<'_>,
    relations: &[(String, String)],
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    if relations.is_empty() {
        return Ok(true);
    }
    let statement = transaction
        .prepare(RELATION_ABSENT, &[Type::TEXT, Type::TEXT], deadline)
        .await?;
    for (schema, name) in relations {
        let reply = transaction
            .query(&statement, &[schema, name], LIMITS, deadline)
            .await?;
        let [row] = reply.rows() else {
            return Err(invalid());
        };
        let [QueryValue::Boolean(absent)] = row.as_slice() else {
            return Err(invalid());
        };
        if !absent {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn authority_scope_matches(
    record: &migra_app::execution::BootstrapRecord,
    expected: &migra_app::execution::BootstrapContext,
    extent: &migra_app::execution::ArtifactRef,
) -> bool {
    let actual = &record.binding.context;
    actual.project_id == expected.project_id
        && actual.scope_id == expected.scope_id
        && (actual.graph_id.is_none() || actual.graph_id == expected.graph_id)
        && record.binding.target.requested_scope.as_ref() == Some(extent)
}

pub(crate) async fn read(
    session: &mut PgSession,
    endpoint: &Endpoint,
    scope: Option<&[String]>,
    authority_context: Option<(
        &migra_app::execution::BootstrapContext,
        &migra_app::execution::ArtifactRef,
    )>,
    absent_relations: &[(String, String)],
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
    let required_relations_absent =
        relations_absent(&mut transaction, absent_relations, deadline).await?;
    let observed = observe_metadata(&mut transaction, deadline).await;
    let (authority, incarnation, authority_revision) = match observed {
        Ok(AuthorityMetadataObservation::AbsentNamespace) => {
            (AuthorityPresence::Absent, None, None)
        }
        Ok(AuthorityMetadataObservation::OccupiedNamespace) => {
            (AuthorityPresence::Unknown, None, None)
        }
        Ok(AuthorityMetadataObservation::Found(metadata)) => {
            match codec.restore_bootstrap(&metadata) {
                Ok(record)
                    if record.physical_target_id == physical
                        && authority_context.is_none_or(|(expected, extent)| {
                            authority_scope_matches(&record, expected, extent)
                        }) =>
                {
                    (
                        AuthorityPresence::Present,
                        Some(record.target_incarnation),
                        Some(metadata.revision),
                    )
                }
                _ => (AuthorityPresence::Unknown, None, None),
            }
        }
        Err(error) if denied(&error) => (AuthorityPresence::Unknown, None, None),
        Err(error) => return Err(error),
    };
    transaction.rollback(deadline).await.map_err(finalize)?;
    Ok(ObservedDatabase {
        physical,
        incarnation,
        authority,
        authority_revision,
        scope_matches,
        required_relations_absent,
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
