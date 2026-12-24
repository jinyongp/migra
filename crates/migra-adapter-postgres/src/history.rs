//! Raw reads of external migration ledgers and the adoption comparison made
//! inside the bootstrap transaction.
//!
//! A ledger is read only at a location the host admitted, only when it is an
//! ordinary table outside any partition or inheritance tree, and only through
//! `ONLY schema.table`. Row security is switched off for the transaction so a
//! policy that would hide rows fails with 42501 instead of returning a subset.
use crate::{catalog, driver::*};
use migra_app::execution::{
    LedgerColumn, LedgerDefinition, LedgerObservationSpec, LedgerRecordCheck, LedgerScalar,
    LedgerValue, ObservedLedger, ObservedLedgerColumn,
};
use serde_json::{Map, Value};
use std::time::Instant;
use tokio_postgres::types::Type;

/// A ledger location outside the registered schemas that the operator's
/// external history policy allows, with the columns it allows there.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowedLedger {
    pub schema: String,
    pub table: String,
    pub columns: Vec<String>,
}

/// Why a requested ledger was not read. No row has been returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerRefusal {
    /// Outside the registered schemas and the allowed ledgers.
    Location,
    Missing,
    /// A partition, a partitioned or inherited table, or not a table.
    NotPlainTable,
    /// A requested column is absent or its type does not carry the scalar.
    ColumnType,
    /// Row security would filter the rows for this role.
    RowSecurity,
}

#[derive(Debug)]
pub enum LedgerReadFailure {
    Refused(LedgerRefusal),
    Driver(DriverFailure),
}

impl From<DriverFailure> for LedgerReadFailure {
    fn from(value: DriverFailure) -> Self {
        Self::Driver(value)
    }
}

/// Business schema and ledgers the adoption plan fixed. Bootstrap commits
/// `_migra` only while both are unchanged under the advisory guard.
#[derive(Clone, Debug, PartialEq)]
pub struct AdoptionExpectation {
    pub catalog: Value,
    pub ledgers: Vec<(LedgerObservationSpec, ObservedLedger)>,
    pub allowed: Vec<AllowedLedger>,
    /// Further adopted ledgers, by schema and table. Their tables are no part
    /// of the schema, and their rows are not compared.
    pub others: Vec<(String, String)>,
}

impl AdoptionExpectation {
    /// Every adopted ledger, the compared ones first.
    pub(crate) fn locations(&self) -> Vec<(String, String)> {
        self.ledgers
            .iter()
            .filter_map(|(spec, _)| Some((spec.schema.clone()?, spec.table.clone())))
            .chain(self.others.iter().cloned())
            .collect()
    }
}

const DEFINITION: &str = "SELECT c.relkind::pg_catalog.text, c.relispartition, \
     EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid OR i.inhparent = c.oid), \
     c.relrowsecurity, c.relforcerowsecurity, \
     (SELECT pg_catalog.jsonb_object_agg(a.attname::pg_catalog.text, pg_catalog.jsonb_build_object(\
        'type', pg_catalog.format_type(a.atttypid, a.atttypmod), \
        'base', CASE WHEN t.typnamespace = 'pg_catalog'::pg_catalog.regnamespace \
          THEN t.typname::pg_catalog.text END, \
        'not_null', a.attnotnull)) \
      FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid = a.atttypid \
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped)::pg_catalog.text \
     FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
     WHERE n.nspname::pg_catalog.text = $1 AND c.relname::pg_catalog.text = $2";

const SETTINGS: &str = "SELECT pg_catalog.set_config('row_security', 'off', true), \
     pg_catalog.set_config('TimeZone', 'UTC', true)";

const ROWS: QueryLimits = QueryLimits {
    rows: 65_536,
    cell_bytes: 1024 * 1024,
    total_bytes: 16 * 1024 * 1024,
};

fn invalid() -> DriverFailure {
    DriverFailure {
        code: DriverFailureCode::InvalidReply,
        stage: DriverStage::Executing,
        sqlstate: None,
    }
}

pub(crate) fn quoted(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

/// The scalar a column of `base` type is read as, if it carries `scalar`.
fn carries(scalar: LedgerScalar, base: &str) -> Option<LedgerScalar> {
    let integer = matches!(base, "int2" | "int4" | "int8");
    let text = matches!(base, "text" | "varchar" | "bpchar");
    match scalar {
        LedgerScalar::Integer if integer => Some(scalar),
        LedgerScalar::Text if text => Some(scalar),
        LedgerScalar::Blob if base == "bytea" => Some(scalar),
        LedgerScalar::Boolean if base == "bool" => Some(scalar),
        LedgerScalar::Timestamp if matches!(base, "timestamptz" | "timestamp") => Some(scalar),
        LedgerScalar::IntegerOrText if integer => Some(LedgerScalar::Integer),
        LedgerScalar::IntegerOrText if text => Some(LedgerScalar::Text),
        _ => None,
    }
}

fn expression(column: &LedgerColumn) -> String {
    let name = quoted(&column.name);
    match column.scalar {
        LedgerScalar::Integer | LedgerScalar::Text | LedgerScalar::IntegerOrText => {
            format!("{name}::pg_catalog.text")
        }
        LedgerScalar::Blob | LedgerScalar::Boolean => name,
        // TimeZone is UTC for this transaction, so a timestamp without time
        // zone is read as UTC.
        LedgerScalar::Timestamp => format!(
            "pg_catalog.to_char({name}::pg_catalog.timestamptz, \
             'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')"
        ),
    }
}

fn admitted(spec: &LedgerObservationSpec, schemas: &[String], allowed: &[AllowedLedger]) -> bool {
    let Some(schema) = &spec.schema else {
        return false;
    };
    let valid = |name: &str| !name.is_empty() && name.len() <= 63 && !name.contains('\0');
    let mut names: Vec<_> = spec.columns.iter().map(|column| &column.name).collect();
    names.sort();
    names.dedup();
    schema != "_migra"
        && valid(schema)
        && valid(&spec.table)
        && !spec.columns.is_empty()
        && spec.columns.len() <= 32
        && names.len() == spec.columns.len()
        && names.iter().all(|name| valid(name))
        && spec.key.iter().all(|key| names.contains(&key))
        && (schemas.contains(schema)
            || allowed.iter().any(|entry| {
                &entry.schema == schema
                    && entry.table == spec.table
                    && names.iter().all(|name| entry.columns.contains(name))
            }))
}

async fn one(
    transaction: &mut PgTransaction<'_>,
    spec: &LedgerObservationSpec,
    schema: &str,
    deadline: Instant,
) -> Result<ObservedLedger, LedgerReadFailure> {
    use LedgerRefusal as R;
    let statement = transaction
        .prepare(DEFINITION, &[Type::TEXT, Type::TEXT], deadline)
        .await?;
    let reply = transaction
        .query(
            &statement,
            &[&schema, &spec.table],
            QueryLimits {
                rows: 1,
                cell_bytes: 1024 * 1024,
                total_bytes: 1024 * 1024,
            },
            deadline,
        )
        .await?;
    let [row] = reply.rows() else {
        return Err(LedgerReadFailure::Refused(R::Missing));
    };
    let [
        QueryValue::Text(kind),
        QueryValue::Boolean(partition),
        QueryValue::Boolean(inherited),
        QueryValue::Boolean(row_security),
        QueryValue::Boolean(force_row_security),
        columns,
    ] = row.as_slice()
    else {
        return Err(invalid().into());
    };
    if kind != "r" || *partition || *inherited {
        return Err(LedgerReadFailure::Refused(R::NotPlainTable));
    }
    let columns: Map<String, Value> = match columns {
        QueryValue::Text(text) => serde_json::from_str(text).map_err(|_| invalid())?,
        QueryValue::Null => Map::new(),
        _ => return Err(invalid().into()),
    };
    let mut described = Vec::with_capacity(spec.columns.len());
    // The scalar each column is read as, once its declared type is known.
    let mut read_as = Vec::with_capacity(spec.columns.len());
    for column in &spec.columns {
        let observed = columns
            .get(&column.name)
            .ok_or(LedgerReadFailure::Refused(R::ColumnType))?;
        let scalar = observed["base"]
            .as_str()
            .and_then(|base| carries(column.scalar, base))
            .ok_or(LedgerReadFailure::Refused(R::ColumnType))?;
        read_as.push(LedgerColumn {
            name: column.name.clone(),
            scalar,
        });
        described.push(ObservedLedgerColumn {
            name: column.name.clone(),
            declared_type: observed["type"].as_str().ok_or_else(invalid)?.to_owned(),
            not_null: observed["not_null"].as_bool().ok_or_else(invalid)?,
        });
    }
    let definition = LedgerDefinition {
        schema: Some(schema.to_owned()),
        table: spec.table.clone(),
        columns: described,
        key: spec.key.clone(),
        attributes: vec![
            ("force_row_security".into(), force_row_security.to_string()),
            ("row_security".into(), row_security.to_string()),
        ],
    };
    let order: Vec<_> = if spec.key.is_empty() {
        spec.columns.iter().map(|column| &column.name).collect()
    } else {
        spec.key.iter().collect()
    };
    let sql = format!(
        "SELECT {} FROM ONLY {}.{} ORDER BY {}",
        read_as
            .iter()
            .map(expression)
            .collect::<Vec<_>>()
            .join(", "),
        quoted(schema),
        quoted(&spec.table),
        order
            .iter()
            .map(|name| quoted(name))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let statement = transaction.prepare(&sql, &[], deadline).await?;
    let reply = match transaction.query(&statement, &[], ROWS, deadline).await {
        Ok(reply) => reply,
        Err(error)
            if *row_security
                && error.code == DriverFailureCode::ServerRejected
                && error.sqlstate.as_deref() == Some("42501") =>
        {
            return Err(LedgerReadFailure::Refused(R::RowSecurity));
        }
        Err(error) => return Err(error.into()),
    };
    let rows = reply
        .into_rows()
        .into_iter()
        .map(|row| {
            row.into_iter()
                .zip(&read_as)
                .map(|(value, column)| match (value, column.scalar) {
                    (QueryValue::Null, _) => Ok(LedgerValue::Null),
                    (QueryValue::Text(text), LedgerScalar::Integer) => {
                        Ok(LedgerValue::Integer(text))
                    }
                    (QueryValue::Text(text), LedgerScalar::Text) => Ok(LedgerValue::Text(text)),
                    (QueryValue::Text(text), LedgerScalar::Timestamp) => {
                        Ok(LedgerValue::Timestamp(text))
                    }
                    (QueryValue::Bytes(bytes), LedgerScalar::Blob) => Ok(LedgerValue::Blob(
                        bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
                    )),
                    (QueryValue::Boolean(value), LedgerScalar::Boolean) => {
                        Ok(LedgerValue::Boolean(value))
                    }
                    _ => Err(invalid()),
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ObservedLedger {
        source_id: spec.source_id.clone(),
        definition,
        rows,
    })
}

/// Read every requested ledger inside the caller's transaction. Locations are
/// admitted before any query is sent.
pub(crate) async fn read(
    transaction: &mut PgTransaction<'_>,
    specs: &[LedgerObservationSpec],
    schemas: &[String],
    allowed: &[AllowedLedger],
    deadline: Instant,
) -> Result<Vec<ObservedLedger>, LedgerReadFailure> {
    if specs.len() > 16 {
        return Err(DriverFailure {
            code: DriverFailureCode::BudgetExceeded,
            stage: DriverStage::BeforeRequest,
            sqlstate: None,
        }
        .into());
    }
    if specs.iter().any(|spec| !admitted(spec, schemas, allowed)) {
        return Err(LedgerReadFailure::Refused(LedgerRefusal::Location));
    }
    if specs.is_empty() {
        return Ok(vec![]);
    }
    let statement = transaction.prepare(SETTINGS, &[], deadline).await?;
    transaction
        .query(
            &statement,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 64,
                total_bytes: 256,
            },
            deadline,
        )
        .await?;
    let mut observed = Vec::with_capacity(specs.len());
    for spec in specs {
        let schema = spec.schema.as_deref().ok_or_else(invalid)?;
        observed.push(one(transaction, spec, schema, deadline).await?);
    }
    Ok(observed)
}

/// Any of these privileges allows `SHARE ROW EXCLUSIVE`; `INSERT` does not.
const RECORD_CHECK: &str = "SELECT \
     pg_catalog.current_setting('standard_conforming_strings') = 'on', \
     pg_catalog.has_table_privilege(c.oid, 'UPDATE, DELETE, TRUNCATE, MAINTAIN') \
     FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
     WHERE n.nspname::pg_catalog.text = $1 AND c.relname::pg_catalog.text = $2";
/// Columns that take no null and have nothing to fill them.
const REQUIRED: &str = "SELECT a.attname::pg_catalog.text FROM pg_catalog.pg_attribute a \
     JOIN pg_catalog.pg_type t ON t.oid = a.atttypid \
     JOIN pg_catalog.pg_class c ON c.oid = a.attrelid \
     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
     WHERE n.nspname::pg_catalog.text = $1 AND c.relname::pg_catalog.text = $2 \
       AND a.attnum > 0 AND NOT a.attisdropped AND a.attnotnull AND NOT a.atthasdef \
       AND a.attidentity = '' AND t.typdefault IS NULL ORDER BY a.attnum";

/// What running SQL files that record in `specs` needs from this connection.
/// The ledgers were read before in the same transaction.
pub(crate) async fn record_check(
    transaction: &mut PgTransaction<'_>,
    specs: &[LedgerObservationSpec],
    deadline: Instant,
) -> Result<LedgerRecordCheck, DriverFailure> {
    let statement = transaction
        .prepare(RECORD_CHECK, &[Type::TEXT, Type::TEXT], deadline)
        .await?;
    let columns = transaction
        .prepare(REQUIRED, &[Type::TEXT, Type::TEXT], deadline)
        .await?;
    let mut check = LedgerRecordCheck {
        conforming_strings: true,
        lockable: true,
        required: vec![],
    };
    for spec in specs {
        let reply = transaction
            .query(
                &statement,
                &[&spec.schema, &spec.table],
                QueryLimits {
                    rows: 1,
                    cell_bytes: 16,
                    total_bytes: 512,
                },
                deadline,
            )
            .await?;
        let [row] = reply.rows() else {
            return Err(invalid());
        };
        let [
            QueryValue::Boolean(conforming),
            QueryValue::Boolean(lockable),
        ] = row.as_slice()
        else {
            return Err(invalid());
        };
        check.conforming_strings &= conforming;
        check.lockable &= lockable;
        let limits = QueryLimits {
            rows: 1600,
            cell_bytes: 64,
            total_bytes: 512 * 1024,
        };
        let reply = transaction
            .query(&columns, &[&spec.schema, &spec.table], limits, deadline)
            .await?;
        for row in reply.into_rows() {
            let [QueryValue::Text(name)] = row.as_slice() else {
                return Err(invalid());
            };
            check.required.push(name.clone());
        }
    }
    Ok(check)
}

/// Compare the live schema and ledgers with the adoption plan. A refused or
/// changed ledger is drift; driver failures stay failures.
pub(crate) async fn unchanged(
    transaction: &mut PgTransaction<'_>,
    schemas: &[String],
    expected: &AdoptionExpectation,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    // Before `read`, whose time zone would render timestamptz constants
    // differently from the plan's snapshot.
    let snapshot = catalog::snapshot(transaction, schemas, deadline).await?;
    let specs: Vec<_> = expected
        .ledgers
        .iter()
        .map(|(spec, _)| spec.clone())
        .collect();
    let ledgers = match read(transaction, &specs, schemas, &expected.allowed, deadline).await {
        Ok(ledgers) => ledgers,
        Err(LedgerReadFailure::Refused(_)) => return Ok(false),
        Err(LedgerReadFailure::Driver(error)) => return Err(error),
    };
    if ledgers
        .iter()
        .zip(&expected.ledgers)
        .any(|(observed, (_, expected))| observed != expected)
    {
        return Ok(false);
    }
    let locations = expected.locations();
    Ok(catalog::same_schema(
        &catalog::exclude(&snapshot, &locations),
        &catalog::exclude(&expected.catalog, &locations),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use migra_app::execution::*;

    fn spec(
        schema: Option<&str>,
        table: &str,
        columns: &[&str],
        key: &[&str],
    ) -> LedgerObservationSpec {
        LedgerObservationSpec {
            source_id: StandardScalars.name("source".into()).unwrap(),
            schema: schema.map(str::to_owned),
            table: table.into(),
            columns: columns
                .iter()
                .map(|name| LedgerColumn {
                    name: (*name).into(),
                    scalar: LedgerScalar::Text,
                })
                .collect(),
            key: key.iter().map(|name| (*name).into()).collect(),
        }
    }

    #[test]
    fn ledger_locations_need_the_registered_scope_or_an_allowed_table() {
        let schemas = ["public".to_owned()];
        let allowed = [AllowedLedger {
            schema: "ops".into(),
            table: "history".into(),
            columns: vec!["id".into(), "name".into()],
        }];
        assert!(admitted(
            &spec(Some("public"), "t", &["id"], &["id"]),
            &schemas,
            &[]
        ));
        assert!(admitted(
            &spec(Some("ops"), "history", &["name"], &[]),
            &schemas,
            &allowed
        ));
        for refused in [
            spec(None, "t", &["id"], &[]),
            spec(Some("_migra"), "t", &["id"], &[]),
            spec(Some("ops"), "history", &["id", "secret"], &[]),
            spec(Some("ops"), "other", &["id"], &[]),
            spec(Some("public"), "t", &["id", "id"], &[]),
            spec(Some("public"), "t", &["id"], &["missing"]),
            spec(Some("public"), "t", &[], &[]),
        ] {
            assert!(!admitted(&refused, &schemas, &allowed), "{refused:?}");
        }
    }

    #[test]
    fn rows_are_read_from_only_the_named_table_with_portable_spellings() {
        let column = |scalar| LedgerColumn {
            name: "a\"b".into(),
            scalar,
        };
        assert_eq!(
            expression(&column(LedgerScalar::Integer)),
            "\"a\"\"b\"::pg_catalog.text"
        );
        assert!(expression(&column(LedgerScalar::Timestamp)).contains("US\"Z\""));
        assert_eq!(
            carries(LedgerScalar::Integer, "int8"),
            Some(LedgerScalar::Integer)
        );
        assert_eq!(carries(LedgerScalar::Integer, "numeric"), None);
        assert!(carries(LedgerScalar::Timestamp, "timestamp").is_some());
        assert_eq!(carries(LedgerScalar::Text, "jsonb"), None);
        // An integer-or-text column is read in the class it was declared as.
        assert_eq!(
            carries(LedgerScalar::IntegerOrText, "int4"),
            Some(LedgerScalar::Integer)
        );
        assert_eq!(
            carries(LedgerScalar::IntegerOrText, "varchar"),
            Some(LedgerScalar::Text)
        );
        assert_eq!(carries(LedgerScalar::IntegerOrText, "bytea"), None);
    }
}
