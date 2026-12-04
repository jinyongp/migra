//! Closed logical table backups. All names are quoted by the adapter and all
//! row values travel as a bound parameter, including strings that resemble SQL.
use crate::{
    driver::{DriverFailure, DriverFailureCode, DriverStage, PgTransaction},
    payload::{ColumnDefinition, QualifiedIdentifier},
    sql::{
        self, Column, CreateTable, GeneratedStatement, Identifier, QualifiedName, ScalarType,
        SchemaCommand, SqlBuildLimits,
    },
};
use serde::{Deserialize, Serialize};
use std::time::Instant;
use tokio_postgres::types::Type;

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BackupCell {
    Null,
    Value { value: String },
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TableBackup {
    pub table: QualifiedIdentifier,
    pub columns: Vec<ColumnDefinition>,
    pub rows: Vec<Vec<BackupCell>>,
}

pub struct TableRestore {
    definition: GeneratedStatement,
    values: String,
    rows: u64,
}

fn invalid() -> DriverFailure {
    DriverFailure {
        code: DriverFailureCode::InvalidConfiguration,
        stage: DriverStage::BeforeRequest,
        sqlstate: None,
    }
}

impl TableRestore {
    pub fn admit(input: TableBackup) -> Result<Self, DriverFailure> {
        if input.columns.is_empty()
            || input.columns.len() > 16
            || input.rows.len() > 512
            || input.columns.iter().any(|column| {
                !matches!(
                    column.scalar,
                    ScalarType::Boolean
                        | ScalarType::Int16
                        | ScalarType::Int32
                        | ScalarType::Int64
                        | ScalarType::Text
                        | ScalarType::Bytes
                )
            })
        {
            return Err(invalid());
        }
        let mut text_bytes = 0usize;
        let mut rows = Vec::with_capacity(input.rows.len());
        for row in input.rows {
            if row.len() != input.columns.len() {
                return Err(invalid());
            }
            let mut bound = Vec::with_capacity(row.len());
            for (cell, column) in row.into_iter().zip(&input.columns) {
                match cell {
                    BackupCell::Null if column.nullable => bound.push(None),
                    BackupCell::Value { value } if valid(&value, column.scalar) => {
                        text_bytes = text_bytes.checked_add(value.len()).ok_or_else(invalid)?;
                        if text_bytes > 256 * 1024 {
                            return Err(invalid());
                        }
                        bound.push(Some(value));
                    }
                    _ => return Err(invalid()),
                }
            }
            rows.push(bound);
        }
        let columns = input
            .columns
            .into_iter()
            .map(|column| {
                Ok(Column {
                    name: Identifier::new(column.name.0).map_err(|error| error.failure)?,
                    scalar: column.scalar,
                    nullable: column.nullable,
                })
            })
            .collect::<Result<_, DriverFailure>>()?;
        let table = QualifiedName {
            schema: Identifier::new(input.table.schema.0).map_err(|error| error.failure)?,
            name: Identifier::new(input.table.name.0).map_err(|error| error.failure)?,
        };
        let definition = sql::generate(
            SchemaCommand::CreateTable(CreateTable { table, columns }),
            SqlBuildLimits {
                statement_bytes: 65_536,
                columns: 16,
            },
        )
        .map_err(|error| error.failure)?;
        Ok(Self {
            definition,
            values: serde_json::to_string(&rows).map_err(|_| invalid())?,
            rows: rows.len() as u64,
        })
    }

    pub fn table(&self) -> &QualifiedName {
        &self.creation().table
    }

    pub(crate) fn fingerprint(&self) -> Result<migra_contracts::Digest, DriverFailure> {
        migra_contracts::codec::canonical_json(
            "migra/postgres-restore-table/1/jcs-rfc8785-v1",
            &serde_json::json!({"definition":self.definition.sql(),"rows":self.values}),
        )
        .map(|encoded| encoded.digest)
        .map_err(|_| invalid())
    }

    fn creation(&self) -> &CreateTable {
        let SchemaCommand::CreateTable(table) = self.definition.command() else {
            unreachable!("closed restore grammar");
        };
        table
    }

    pub(crate) async fn install(
        &self,
        transaction: &mut PgTransaction<'_>,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        transaction
            .execute_schema(&self.definition, deadline)
            .await?;
        if self.rows == 0 {
            return Ok(());
        }
        let creation = self.creation();
        let names = creation
            .columns
            .iter()
            .map(|column| column.name.quoted())
            .collect::<Vec<_>>()
            .join(", ");
        let values = creation
            .columns
            .iter()
            .enumerate()
            .map(|(index, column)| {
                format!(
                    "(item.value OPERATOR(pg_catalog.->>) {index})::{}",
                    column.scalar.sql()
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "INSERT INTO {} ({names}) SELECT {values} FROM pg_catalog.jsonb_array_elements($1::pg_catalog.text::pg_catalog.jsonb) AS item(value)",
            creation.table.quoted()
        );
        let insert = transaction.prepare(&sql, &[Type::TEXT], deadline).await?;
        let inserted = transaction
            .execute(&insert, &[&self.values], deadline)
            .await?;
        if inserted.affected_rows != self.rows {
            return Err(invalid());
        }
        Ok(())
    }
}

fn valid(value: &str, scalar: ScalarType) -> bool {
    if value.contains('\0') || value.len() > 8192 {
        return false;
    }
    match scalar {
        ScalarType::Boolean => matches!(value, "true" | "false"),
        ScalarType::Int16 => value
            .parse::<i16>()
            .is_ok_and(|number| number.to_string() == value),
        ScalarType::Int32 => value
            .parse::<i32>()
            .is_ok_and(|number| number.to_string() == value),
        ScalarType::Int64 => value
            .parse::<i64>()
            .is_ok_and(|number| number.to_string() == value),
        ScalarType::Text => true,
        ScalarType::Bytes => value.strip_prefix("\\x").is_some_and(|hex| {
            hex.len() % 2 == 0
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }),
        _ => false,
    }
}
