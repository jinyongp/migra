//! Commit scope evidence under the same authority CAS as the effect and journal.
use super::*;
use std::collections::BTreeSet;

const MARKER: &str = "migra.scope-footprint/1";
const PAGE_SIZE: i64 = 128;

#[derive(Default)]
pub(super) enum Footprint {
    #[default]
    Unknown,
    Scoped(Vec<String>),
    Proven(Vec<String>),
}
impl Footprint {
    pub(super) fn prove_scope_metadata(&mut self, previous: Option<&ScopeAdmission>) {
        if let Self::Scoped(mut schemas) = std::mem::take(self) {
            schemas.extend(
                previous
                    .into_iter()
                    .flat_map(|scope| scope.schemas.iter().cloned()),
            );
            schemas.sort();
            schemas.dedup();
            if scope_admission::valid_members(&schemas) {
                *self = Self::Proven(schemas);
            }
        }
    }

    pub(super) async fn admit_statement(
        &mut self,
        transaction: &mut PgTransaction<'_>,
        statement: &crate::sql::GeneratedStatement,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        // The typed single-table creation has no references to other schemas.
        // Database-wide DDL hooks and any further statement leave the revision
        // unattributed. Scope evidence never grants permission to execute.
        if let Self::Scoped(schemas) = std::mem::take(self)
            && let crate::sql::SchemaCommand::CreateTable(create) = statement.command()
            && schemas
                .iter()
                .any(|schema| schema == create.table.schema.as_str())
        {
            let query = transaction
                .prepare(NO_EVENT_TRIGGERS, &[], deadline)
                .await?;
            let reply = transaction
                .query(&query, &[], READ_LIMITS, deadline)
                .await?;
            match reply.rows() {
                [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)]) => {
                    *self = Self::Proven(schemas);
                }
                [row] if matches!(row.as_slice(), [QueryValue::Boolean(false)]) => {}
                _ => return Err(invalid()),
            }
        }
        Ok(())
    }

    pub(super) async fn write(
        &self,
        transaction: &mut PgTransaction<'_>,
        revision: i64,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        let Self::Proven(schemas) = self else {
            return Ok(());
        };
        if !scope_admission::valid_members(schemas) {
            return Err(invalid());
        }
        let bytes = serde_json::to_vec(schemas).map_err(|_| invalid())?;
        mark(transaction, revision, MARKER, &bytes, deadline).await
    }
}

/// Keep `bytes` under `marker` beside the receipt of an authority revision.
/// Older writers can issue admission records only with an empty right key, and
/// readers select the marker they know.
pub(super) async fn mark(
    transaction: &mut PgTransaction<'_>,
    revision: i64,
    marker: &str,
    bytes: &[u8],
    deadline: Instant,
) -> Result<(), DriverFailure> {
    let key = revision.to_string();
    let statement = transaction
        .prepare(
            records::INSERT_RECORD,
            &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BYTEA],
            deadline,
        )
        .await?;
    let result = transaction
        .execute(&statement, &[&"admission", &key, &marker, &bytes], deadline)
        .await?;
    if result.affected_rows != 1 {
        return Err(invalid());
    }
    Ok(())
}

const NO_EVENT_TRIGGERS: &str = "SELECT NOT EXISTS (SELECT FROM pg_catalog.pg_event_trigger)";
const SCAN: &str = r#"SELECT id_left, revision, record FROM "_migra"."records"
 WHERE namespace = 'admission' AND id_left = ANY($1) AND id_right = $2"#;

pub(super) async fn disjoint(
    transaction: &mut PgTransaction<'_>,
    mut after: i64,
    through: i64,
    schemas: &[String],
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    if after < 1 || through < after {
        return Ok(false);
    }
    if after == through {
        return Ok(true);
    }
    let query = transaction
        .prepare(SCAN, &[Type::TEXT_ARRAY, Type::TEXT], deadline)
        .await?;
    while after < through {
        let end = after.saturating_add(PAGE_SIZE).min(through);
        let keys = ((after + 1)..=end)
            .map(|revision| revision.to_string())
            .collect::<Vec<_>>();
        let reply = transaction
            .query(
                &query,
                &[&keys, &MARKER],
                QueryLimits {
                    rows: keys.len(),
                    cell_bytes: 64 * 1024,
                    total_bytes: 4 * 1024 * 1024,
                },
                deadline,
            )
            .await?;
        if !covers_disjoint(&keys, reply.rows(), schemas)? {
            return Ok(false);
        }
        after = end;
    }
    Ok(true)
}

fn covers_disjoint(
    keys: &[String],
    rows: &[Vec<QueryValue>],
    schemas: &[String],
) -> Result<bool, DriverFailure> {
    let mut missing: BTreeSet<_> = keys.iter().map(String::as_str).collect();
    for row in rows {
        let [
            QueryValue::Text(key),
            QueryValue::Int64(1),
            QueryValue::Bytes(bytes),
        ] = row.as_slice()
        else {
            return Err(invalid());
        };
        let observed: Vec<String> = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if !missing.remove(key.as_str()) || !scope_admission::valid_members(&observed) {
            return Err(invalid());
        }
        if observed.iter().any(|schema| schemas.contains(schema)) {
            return Ok(false);
        }
    }
    Ok(missing.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(key: &str, schema: &str) -> Vec<QueryValue> {
        vec![
            QueryValue::Text(key.into()),
            QueryValue::Int64(1),
            QueryValue::Bytes(serde_json::to_vec(&[schema]).unwrap()),
        ]
    }

    #[test]
    fn disjoint_coverage_requires_every_exact_revision() {
        let keys = ["3".into(), "4".into()];
        let selected = ["public".into()];
        let proof = |rows: &[Vec<QueryValue>]| covers_disjoint(&keys, rows, &selected).unwrap();
        assert!(proof(&[marker("4", "warehouse"), marker("3", "billing")]));
        assert!(!proof(&[marker("4", "warehouse")]));
        assert!(!proof(&[marker("3", "public"), marker("4", "warehouse")]));
        assert!(
            covers_disjoint(
                &keys,
                &[marker("3", "billing"), marker("3", "warehouse")],
                &selected,
            )
            .is_err()
        );
    }
}
