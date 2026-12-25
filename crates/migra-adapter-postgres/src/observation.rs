//! Read a single explicit PostgreSQL database through its original session.
use crate::{
    driver::*,
    inspection::SchemaCapture,
    ledger::{AuthorityMetadataObservation, observe_metadata},
    record_codec::PostgresRecordCodec,
};
use migra_app::execution::{
    AuthorityPresence, IncarnationId, PhysicalTargetId, ScalarSemantics, StandardScalars,
};
use serde_json::{Map, Value};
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
const RELATION_COLUMNS: &str = "
    SELECT ns.nspname::pg_catalog.text, rel.relname::pg_catalog.text,
           pg_catalog.jsonb_build_object(
               'kind', rel.relkind::pg_catalog.text,
               'persistence', rel.relpersistence::pg_catalog.text,
               'partition', rel.relispartition,
               'row_security', rel.relrowsecurity,
               'force_row_security', rel.relforcerowsecurity
           )::pg_catalog.text,
           col.attname::pg_catalog.text,
           CASE WHEN col.attnum IS NOT NULL THEN pg_catalog.jsonb_build_object(
               'position', col.attnum,
               'type_schema', tns.nspname,
               'type', ty.typname,
               'type_modifier', col.atttypmod,
               'not_null', col.attnotnull,
               'has_default', col.atthasdef,
               'identity', col.attidentity::pg_catalog.text,
               'generated', col.attgenerated::pg_catalog.text
           )::pg_catalog.text END
    FROM pg_catalog.pg_namespace AS ns
    JOIN pg_catalog.pg_class AS rel ON rel.relnamespace = ns.oid
    LEFT JOIN pg_catalog.pg_attribute AS col
        ON col.attrelid = rel.oid AND col.attnum > 0 AND NOT col.attisdropped
    LEFT JOIN pg_catalog.pg_type AS ty ON col.atttypid = ty.oid
    LEFT JOIN pg_catalog.pg_namespace AS tns ON ty.typnamespace = tns.oid
    WHERE ns.nspname::pg_catalog.text = ANY($1::pg_catalog.text[])
      AND rel.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
    LIMIT 513";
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
    pub relation_columns: Option<Value>,
    pub catalog: Option<Value>,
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

pub(crate) fn finalize(error: TransactionEndFailure) -> DriverFailure {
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

pub(crate) async fn relation_columns(
    transaction: &mut PgTransaction<'_>,
    schemas: &[String],
    deadline: Instant,
) -> Result<Value, DriverFailure> {
    let statement = transaction
        .prepare(RELATION_COLUMNS, &[Type::TEXT_ARRAY], deadline)
        .await?;
    let reply = transaction
        .query(
            &statement,
            &[&schemas],
            QueryLimits {
                rows: 512,
                cell_bytes: 1024,
                total_bytes: 524_288,
            },
            deadline,
        )
        .await?;
    let mut inventory: Map<String, Value> = schemas
        .iter()
        .map(|schema| (schema.clone(), Value::Object(Map::new())))
        .collect();
    for row in reply.into_rows() {
        let [
            QueryValue::Text(schema),
            QueryValue::Text(relation),
            QueryValue::Text(definition),
            column,
            column_definition,
        ] = row.as_slice()
        else {
            return Err(invalid());
        };
        let relationships = inventory
            .get_mut(schema)
            .and_then(Value::as_object_mut)
            .ok_or_else(invalid)?;
        let properties = relationships.entry(relation.clone()).or_insert(Value::Null);
        if properties.is_null() {
            let mut shape: Map<String, Value> =
                serde_json::from_str(definition).map_err(|_| invalid())?;
            shape.insert("columns".into(), Value::Object(Map::new()));
            *properties = Value::Object(shape);
        }
        match (column, column_definition) {
            (QueryValue::Null, QueryValue::Null) => {}
            (QueryValue::Text(name), QueryValue::Text(definition)) => {
                let columns = properties["columns"].as_object_mut().ok_or_else(invalid)?;
                let definition = serde_json::from_str::<Map<String, Value>>(definition)
                    .map_err(|_| invalid())?;
                if columns
                    .insert(name.clone(), Value::Object(definition))
                    .is_some()
                {
                    return Err(invalid());
                }
            }
            _ => return Err(invalid()),
        }
    }
    Ok(Value::Object(inventory))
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

pub(crate) struct ScopeObservation<'a> {
    pub(crate) schemas: Option<&'a [String]>,
    pub(crate) authority_context: Option<(
        &'a migra_app::execution::BootstrapContext,
        &'a migra_app::execution::ArtifactRef,
    )>,
    pub(crate) absent_relations: &'a [(String, String)],
    pub(crate) capture: SchemaCapture,
    pub(crate) require_private_bootstrap: bool,
}

pub(crate) async fn read(
    session: &mut PgSession,
    endpoint: &Endpoint,
    selected: ScopeObservation<'_>,
    codec: &PostgresRecordCodec,
    deadline: Instant,
) -> Result<ObservedDatabase, DriverFailure> {
    let ScopeObservation {
        schemas: scope,
        authority_context,
        absent_relations,
        capture,
        require_private_bootstrap,
    } = selected;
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
    let mut required_relations_absent =
        relations_absent(&mut transaction, absent_relations, deadline).await?;
    let (mut columns, mut catalog) = (None, None);
    if let (Some(schemas), Some(true)) = (scope, scope_matches) {
        if capture == SchemaCapture::CatalogAndColumns {
            columns = Some(relation_columns(&mut transaction, schemas, deadline).await?);
        }
        if capture != SchemaCapture::Nothing {
            catalog = Some(crate::catalog::snapshot(&mut transaction, schemas, deadline).await?);
        }
    }
    let observed = observe_metadata(&mut transaction, deadline).await;
    let (authority, incarnation, authority_revision) = match observed {
        Ok(AuthorityMetadataObservation::AbsentNamespace) => {
            (AuthorityPresence::Absent, None, None)
        }
        Ok(AuthorityMetadataObservation::OccupiedNamespace) => {
            (AuthorityPresence::Unknown, None, None)
        }
        Ok(AuthorityMetadataObservation::Found(metadata)) => {
            if let Ok(record) = codec.restore_bootstrap(&metadata) {
                let admitted = if let Some((expected, extent)) = authority_context {
                    crate::ledger::scope_admission::read(&mut transaction, Some(expected), deadline)
                        .await?
                        .matches(&record, expected, extent, scope)
                } else {
                    true
                };
                if record.physical_target_id == physical && admitted {
                    (
                        AuthorityPresence::Present,
                        Some(record.target_incarnation),
                        Some(metadata.revision),
                    )
                } else {
                    (AuthorityPresence::Unknown, None, None)
                }
            } else {
                (AuthorityPresence::Unknown, None, None)
            }
        }
        Err(error) if denied(&error) => (AuthorityPresence::Unknown, None, None),
        Err(error) => return Err(error),
    };
    if require_private_bootstrap {
        required_relations_absent = required_relations_absent
            && authority_revision == Some(1)
            && crate::ledger::private_database(&mut transaction, true, deadline).await?;
    }
    transaction.rollback(deadline).await.map_err(finalize)?;
    Ok(ObservedDatabase {
        physical,
        incarnation,
        authority,
        authority_revision,
        scope_matches,
        required_relations_absent,
        relation_columns: columns,
        catalog,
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
