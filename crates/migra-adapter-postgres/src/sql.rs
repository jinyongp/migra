//! Generated schema statements only. No raw SQL/type/default expression can be
//! smuggled into this path; native scripts retain their separate opaque profile.
use crate::driver::{DriverFailure, DriverFailureCode, DriverStage};
use std::collections::BTreeSet;
mod objects;
pub use objects::*;

impl crate::driver::PgTransaction<'_> {
    /// Executes only a statement produced by this module's closed schema builder.
    /// The caller still owns permission, target identity, receipt and commit.
    pub async fn execute_schema(
        &mut self,
        statement: &GeneratedStatement,
        deadline: std::time::Instant,
    ) -> Result<crate::driver::StatementReply, DriverFailure> {
        statement.require_transactional()?;
        let prepared = self.prepare(statement.sql(), &[], deadline).await?;
        self.execute(&prepared, &[], deadline).await
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SqlBuildViolation {
    InvalidIdentifier,
    IdentifierTooLong,
    InvalidLimits,
    EmptyTable,
    DuplicateColumn,
    ColumnBudget,
    StatementBudget,
    NonNullableAddColumn,
    EmptyKeys,
    DuplicateKey,
    KeyBudget,
    ForeignKeyArity,
    InvalidIndexOptions,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SqlBuildFailure {
    pub violation: SqlBuildViolation,
    pub failure: DriverFailure,
    pub observed: Option<usize>,
    pub limit: Option<usize>,
}
fn failure(
    violation: SqlBuildViolation,
    observed: Option<usize>,
    limit: Option<usize>,
) -> SqlBuildFailure {
    SqlBuildFailure {
        violation,
        observed,
        limit,
        failure: DriverFailure {
            code: match violation {
                SqlBuildViolation::ColumnBudget
                | SqlBuildViolation::StatementBudget
                | SqlBuildViolation::KeyBudget => DriverFailureCode::BudgetExceeded,
                _ => DriverFailureCode::InvalidConfiguration,
            },
            stage: DriverStage::BeforeRequest,
            sqlstate: None,
        },
    }
}
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct Identifier(String);
impl Identifier {
    /// This profile uses PostgreSQL's standard63-byte identifier bound. Reject
    /// instead of silently relying on server-side truncation/aliasing.
    pub fn new(value: String) -> Result<Self, SqlBuildFailure> {
        if value.len() > 63 {
            return Err(failure(
                SqlBuildViolation::IdentifierTooLong,
                Some(value.len()),
                Some(63),
            ));
        }
        if value.is_empty() || value.contains('\0') {
            return Err(failure(SqlBuildViolation::InvalidIdentifier, None, None));
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    pub(crate) fn quoted(&self) -> String {
        format!("\"{}\"", self.0.replace('"', "\"\""))
    }
}
#[derive(Clone, Eq, PartialEq)]
pub struct QualifiedName {
    pub schema: Identifier,
    pub name: Identifier,
}
impl QualifiedName {
    pub(crate) fn quoted(&self) -> String {
        format!("{}.{}", self.schema.quoted(), self.name.quoted())
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ScalarType {
    Boolean,
    Int16,
    Int32,
    Int64,
    Float32,
    Float64,
    Numeric,
    Text,
    Bytes,
    Json,
    Jsonb,
    Uuid,
    Date,
    Timestamp,
    TimestampTz,
}
impl ScalarType {
    pub(crate) fn sql(self) -> &'static str {
        match self {
            Self::Boolean => "pg_catalog.bool",
            Self::Int16 => "pg_catalog.int2",
            Self::Int32 => "pg_catalog.int4",
            Self::Int64 => "pg_catalog.int8",
            Self::Float32 => "pg_catalog.float4",
            Self::Float64 => "pg_catalog.float8",
            Self::Numeric => "pg_catalog.numeric",
            Self::Text => "pg_catalog.text",
            Self::Bytes => "pg_catalog.bytea",
            Self::Json => "pg_catalog.json",
            Self::Jsonb => "pg_catalog.jsonb",
            Self::Uuid => "pg_catalog.uuid",
            Self::Date => "pg_catalog.date",
            Self::Timestamp => "pg_catalog.timestamp",
            Self::TimestampTz => "pg_catalog.timestamptz",
        }
    }
}
#[derive(Clone, Eq, PartialEq)]
pub struct Column {
    pub name: Identifier,
    pub scalar: ScalarType,
    pub nullable: bool,
}
#[derive(Clone, Eq, PartialEq)]
pub struct CreateTable {
    pub table: QualifiedName,
    pub columns: Vec<Column>,
}
#[derive(Clone, Eq, PartialEq)]
pub struct AddColumn {
    pub table: QualifiedName,
    pub column: Column,
}
#[derive(Clone, Eq, PartialEq)]
pub enum SchemaCommand {
    CreateSchema { name: Identifier },
    CreateTable(CreateTable),
    AddNullableColumn(AddColumn),
    Constraint(ConstraintCommand),
    Btree(BtreeCommand),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SqlBuildLimits {
    pub statement_bytes: usize,
    pub columns: usize,
}
/// Original typed intent and generated bytes; no effect receipt, authorization
/// or current-target eligibility is created by building this statement.
pub struct GeneratedStatement {
    command: SchemaCommand,
    sql: String,
}

/// An atomic pair may only append a new nullable column to the table it creates.
pub fn atomic_table_creation<'a>(
    first: &'a GeneratedStatement,
    second: &GeneratedStatement,
) -> Option<&'a QualifiedName> {
    let SchemaCommand::CreateTable(create) = first.command() else {
        return None;
    };
    let SchemaCommand::AddNullableColumn(add) = second.command() else {
        return None;
    };
    (create.table == add.table
        && add.column.nullable
        && create.columns.len() < 1600
        && !create
            .columns
            .iter()
            .any(|column| column.name == add.column.name))
    .then_some(&create.table)
}

/// Compare the typed replacement with the ordered columns of the source pair.
pub fn matches_folded_table(
    original: [&GeneratedStatement; 2],
    replacement: &GeneratedStatement,
) -> bool {
    let [first, second] = original;
    let (
        SchemaCommand::CreateTable(create),
        SchemaCommand::AddNullableColumn(add),
        SchemaCommand::CreateTable(folded),
    ) = (first.command(), second.command(), replacement.command())
    else {
        return false;
    };
    atomic_table_creation(first, second).is_some_and(|table| table == &folded.table)
        && folded
            .columns
            .iter()
            .eq(create.columns.iter().chain(std::iter::once(&add.column)))
}

impl GeneratedStatement {
    /// A syntax-level minimum requirement. Actual relation kind, partitioning,
    /// permissions and supported execution profile still require live admission.
    pub fn requires_autocommit(&self) -> bool {
        matches!(&self.command, SchemaCommand::Btree(command) if command.concurrently())
    }
    pub(crate) fn require_transactional(&self) -> Result<(), DriverFailure> {
        if self.requires_autocommit() {
            return Err(DriverFailure {
                code: DriverFailureCode::InvalidConfiguration,
                stage: DriverStage::BeforeRequest,
                sqlstate: None,
            });
        }
        Ok(())
    }
    pub fn command(&self) -> &SchemaCommand {
        &self.command
    }
    pub fn sql(&self) -> &str {
        &self.sql
    }
}
fn append(sql: &mut String, value: &str, limit: usize) -> Result<(), SqlBuildFailure> {
    if value.len() > limit.saturating_sub(sql.len()) {
        return Err(failure(
            SqlBuildViolation::StatementBudget,
            sql.len().checked_add(value.len()),
            Some(limit),
        ));
    }
    sql.push_str(value);
    Ok(())
}
fn column(sql: &mut String, value: &Column, limit: usize) -> Result<(), SqlBuildFailure> {
    append(sql, &value.name.quoted(), limit)?;
    append(sql, " ", limit)?;
    append(sql, value.scalar.sql(), limit)?;
    append(
        sql,
        if value.nullable { " NULL" } else { " NOT NULL" },
        limit,
    )
}
pub fn generate(
    command: SchemaCommand,
    limits: SqlBuildLimits,
) -> Result<GeneratedStatement, SqlBuildFailure> {
    if limits.statement_bytes == 0 || limits.statement_bytes > 1024 * 1024 || limits.columns > 1600
    {
        return Err(failure(SqlBuildViolation::InvalidLimits, None, None));
    }
    let limit = limits.statement_bytes;
    let mut sql = String::new();
    match &command {
        SchemaCommand::CreateSchema { name } => {
            append(&mut sql, "CREATE SCHEMA ", limit)?;
            append(&mut sql, &name.quoted(), limit)?;
        }
        SchemaCommand::CreateTable(value) => {
            if value.columns.is_empty() {
                return Err(failure(SqlBuildViolation::EmptyTable, Some(0), None));
            }
            if value.columns.len() > limits.columns {
                return Err(failure(
                    SqlBuildViolation::ColumnBudget,
                    Some(value.columns.len()),
                    Some(limits.columns),
                ));
            }
            let mut names = BTreeSet::new();
            if value
                .columns
                .iter()
                .any(|column| !names.insert(&column.name))
            {
                return Err(failure(SqlBuildViolation::DuplicateColumn, None, None));
            }
            append(&mut sql, "CREATE TABLE ", limit)?;
            append(&mut sql, &value.table.quoted(), limit)?;
            append(&mut sql, " (", limit)?;
            for (index, value) in value.columns.iter().enumerate() {
                if index != 0 {
                    append(&mut sql, ", ", limit)?;
                }
                column(&mut sql, value, limit)?;
            }
            append(&mut sql, ")", limit)?;
        }
        SchemaCommand::AddNullableColumn(value) => {
            if !value.column.nullable {
                return Err(failure(SqlBuildViolation::NonNullableAddColumn, None, None));
            }
            append(&mut sql, "ALTER TABLE ", limit)?;
            append(&mut sql, &value.table.quoted(), limit)?;
            append(&mut sql, " ADD COLUMN ", limit)?;
            column(&mut sql, &value.column, limit)?;
        }
        SchemaCommand::Constraint(value) => objects::constraint(&mut sql, value, limits)?,
        SchemaCommand::Btree(value) => objects::btree(&mut sql, value, limits)?,
    }
    Ok(GeneratedStatement { command, sql })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identifier(value: &str) -> Identifier {
        Identifier::new(value.into()).unwrap()
    }
    fn table() -> QualifiedName {
        QualifiedName {
            schema: identifier("arbitrary/schema"),
            name: identifier("user\"; COMMIT; --"),
        }
    }
    fn column(value: &str, scalar: ScalarType, nullable: bool) -> Column {
        Column {
            name: identifier(value),
            scalar,
            nullable,
        }
    }
    fn limits() -> SqlBuildLimits {
        SqlBuildLimits {
            statement_bytes: 4096,
            columns: 32,
        }
    }
    #[test]
    fn generated_schema_ddl_quotes_identifiers_and_never_treats_their_contents_as_commands() {
        let command = SchemaCommand::CreateTable(CreateTable {
            table: table(),
            columns: vec![
                column("主キー", ScalarType::Int64, false),
                column("a\"b", ScalarType::Text, true),
            ],
        });
        let generated = generate(command.clone(), limits()).unwrap();
        assert!(generated.command() == &command);
        assert_eq!(
            generated.sql(),
            "CREATE TABLE \"arbitrary/schema\".\"user\"\"; COMMIT; --\" (\"主キー\" pg_catalog.int8 NOT NULL, \"a\"\"b\" pg_catalog.text NULL)"
        );
        assert_eq!(
            generate(
                SchemaCommand::CreateSchema {
                    name: identifier("分岐.tenant")
                },
                limits()
            )
            .unwrap()
            .sql(),
            "CREATE SCHEMA \"分岐.tenant\""
        );
    }
    #[test]
    fn identifier_limits_are_bytes_and_never_silently_truncate() {
        for invalid in ["".into(), "bad\0name".into()] {
            assert_eq!(
                Identifier::new(invalid).err().unwrap().violation,
                SqlBuildViolation::InvalidIdentifier
            );
        }
        assert!(Identifier::new("x".repeat(63)).is_ok());
        assert_eq!(
            Identifier::new("x".repeat(64)).err().unwrap().violation,
            SqlBuildViolation::IdentifierTooLong
        );
        assert!(Identifier::new("界".repeat(21)).is_ok());
        assert_eq!(
            Identifier::new("界".repeat(22)).err().unwrap().observed,
            Some(66)
        );
    }
    #[test]
    fn invalid_table_shapes_and_limits_fail_before_any_driver_work() {
        let empty = SchemaCommand::CreateTable(CreateTable {
            table: table(),
            columns: vec![],
        });
        assert_eq!(
            generate(empty, limits()).err().unwrap().violation,
            SqlBuildViolation::EmptyTable
        );
        let duplicate = SchemaCommand::CreateTable(CreateTable {
            table: table(),
            columns: vec![
                column("x", ScalarType::Text, true),
                column("x", ScalarType::Int64, false),
            ],
        });
        assert_eq!(
            generate(duplicate, limits()).err().unwrap().violation,
            SqlBuildViolation::DuplicateColumn
        );
        let command = SchemaCommand::CreateTable(CreateTable {
            table: table(),
            columns: vec![column("x", ScalarType::Text, true)],
        });
        let budget = generate(
            command.clone(),
            SqlBuildLimits {
                columns: 0,
                ..limits()
            },
        )
        .err()
        .unwrap();
        assert_eq!(budget.violation, SqlBuildViolation::ColumnBudget);
        assert_eq!(budget.failure.code, DriverFailureCode::BudgetExceeded);
        let budget = generate(
            command,
            SqlBuildLimits {
                statement_bytes: 16,
                ..limits()
            },
        )
        .err()
        .unwrap();
        assert_eq!(budget.violation, SqlBuildViolation::StatementBudget);
        assert_eq!(budget.failure.stage, DriverStage::BeforeRequest);
    }
    #[test]
    fn nullable_column_path_contains_no_default_or_raw_type_expression() {
        let command = SchemaCommand::AddNullableColumn(AddColumn {
            table: QualifiedName {
                schema: identifier("tenant"),
                name: identifier("items"),
            },
            column: column("detail", ScalarType::Jsonb, true),
        });
        assert_eq!(
            generate(command, limits()).unwrap().sql(),
            "ALTER TABLE \"tenant\".\"items\" ADD COLUMN \"detail\" pg_catalog.jsonb NULL"
        );
        let bad = SchemaCommand::AddNullableColumn(AddColumn {
            table: table(),
            column: column("required", ScalarType::Text, false),
        });
        assert_eq!(
            generate(bad, limits()).err().unwrap().violation,
            SqlBuildViolation::NonNullableAddColumn
        );
    }
}
