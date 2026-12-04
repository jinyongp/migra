//! Preserve the exact identity of a bare table in the same transaction as its
//! creation. Reverse is permitted only while that table is empty and unchanged.
use super::*;
use crate::sql::{Identifier, QualifiedName};
use serde::{Deserialize, Serialize};

const FINGERPRINT: &str = r#"SELECT c.oid::pg_catalog.int8, c.relfilenode::pg_catalog.int8, c.xmin::pg_catalog.text, pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.jsonb_build_object(
    'relation', pg_catalog.to_jsonb(c) - 'relpages' - 'reltuples' - 'relallvisible' - 'relallfrozen',
    'columns', (SELECT pg_catalog.jsonb_agg(pg_catalog.to_jsonb(a) ORDER BY a.attnum) FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0),
    'constraints', (SELECT pg_catalog.jsonb_agg(pg_catalog.to_jsonb(k) ORDER BY k.oid) FROM pg_catalog.pg_constraint k WHERE k.conrelid = c.oid),
    'comments', (SELECT pg_catalog.jsonb_agg(pg_catalog.to_jsonb(m) ORDER BY m.objsubid) FROM pg_catalog.pg_description m WHERE m.objoid = c.oid AND m.classoid = 'pg_catalog.pg_class'::pg_catalog.regclass)
)::pg_catalog.text, 'UTF8')) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind = 'r' AND c.relpersistence = 'p'
 AND NOT c.relhasindex AND NOT c.relhastriggers AND NOT c.relrowsecurity AND NOT c.relispartition
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid OR i.inhparent = c.oid)
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint k WHERE (k.conrelid = c.oid AND k.contype <> 'n') OR k.confrelid = c.oid)
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attrdef a WHERE a.adrelid = c.oid)
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.refobjid = c.oid AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass
    AND d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.deptype = 'a')"#;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreatedTableWitness {
    pub schema: String,
    pub table: String,
    pub oid: u32,
    pub storage_node: u32,
    pub catalog_transaction: String,
    pub fingerprint: migra_contracts::Digest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AbsentColumnWitness {
    pub relation: CreatedTableWitness,
    pub column: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddedColumnWitness {
    pub relation: CreatedTableWitness,
    pub column: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReverseWitness {
    Table(CreatedTableWitness),
    Column(AddedColumnWitness),
}

impl ReverseWitness {
    pub(super) fn relation(&self) -> &CreatedTableWitness {
        match self {
            Self::Table(relation) => relation,
            Self::Column(witness) => &witness.relation,
        }
    }

    fn column(&self) -> Option<&str> {
        match self {
            Self::Table(_) => None,
            Self::Column(witness) => Some(&witness.column),
        }
    }

    fn bytes(&self) -> Result<Vec<u8>, DriverFailure> {
        match self {
            Self::Table(witness) => serde_json::to_vec(witness),
            Self::Column(witness) => serde_json::to_vec(witness),
        }
        .map_err(|_| malformed())
    }
}

const COLUMN_PRESENT: &str = "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = $1::pg_catalog.int8::pg_catalog.oid AND attnum > 0 AND NOT attisdropped AND attname = $2)";

async fn column_absent(
    transaction: &mut PgTransaction<'_>,
    oid: u32,
    column: &str,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    let read = transaction
        .prepare(COLUMN_PRESENT, &[Type::INT8, Type::TEXT], deadline)
        .await?;
    let reply = transaction
        .query(
            &read,
            &[&i64::from(oid), &column],
            QueryLimits {
                rows: 1,
                cell_bytes: 16,
                total_bytes: 128,
            },
            deadline,
        )
        .await?;
    match reply.rows() {
        [row] if matches!(row.as_slice(), [QueryValue::Boolean(present)] if !present) => Ok(true),
        [row] if matches!(row.as_slice(), [QueryValue::Boolean(true)]) => Ok(false),
        _ => Err(malformed()),
    }
}

pub(super) async fn lock_absent_column(
    transaction: &mut PgTransaction<'_>,
    expected: &AbsentColumnWitness,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    let relation = &expected.relation;
    let name = name(relation)?;
    let lock = transaction
        .prepare(
            &format!("LOCK TABLE ONLY {name} IN ACCESS EXCLUSIVE MODE"),
            &[],
            deadline,
        )
        .await?;
    transaction.execute(&lock, &[], deadline).await?;
    Ok(
        fingerprint(transaction, &relation.schema, &relation.table, deadline)
            .await?
            .as_ref()
            == Some(relation)
            && column_absent(transaction, relation.oid, &expected.column, deadline).await?,
    )
}

pub struct OriginalTable<'a> {
    pub run: &'a RunId,
    pub effect: &'a EffectId,
    pub receipt: &'a [u8],
    pub schema: &'a str,
    pub table: &'a str,
}

pub(super) async fn verify_original_tables(
    transaction: &mut PgTransaction<'_>,
    tables: &[OriginalTable<'_>],
    lock_tables: bool,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    let read = transaction
        .prepare(
            OBSERVE_RECORD,
            &[Type::TEXT, Type::TEXT, Type::TEXT],
            deadline,
        )
        .await?;
    let mut ordered = tables.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|table| (table.schema, table.table));
    if ordered
        .windows(2)
        .any(|pair| (pair[0].schema, pair[0].table) == (pair[1].schema, pair[1].table))
    {
        return Ok(false);
    }
    for table in ordered {
        let key = witness_key(table.effect)?;
        let observed = transaction
            .query(
                &read,
                &[&"effect", &table.run.as_str(), &key],
                READ_LIMITS,
                deadline,
            )
            .await?;
        let Some((_, record)) = current_record(observed.into_rows())? else {
            return Ok(false);
        };
        let witness: CreatedTableWitness =
            serde_json::from_slice(&record).map_err(|_| malformed())?;
        let original = transaction
            .query(
                &read,
                &[&"effect", &table.run.as_str(), &table.effect.as_str()],
                READ_LIMITS,
                deadline,
            )
            .await?;
        if witness.schema != table.schema
            || witness.table != table.table
            || !current_record(original.into_rows())?
                .is_some_and(|(_, receipt)| receipt == table.receipt)
        {
            return Ok(false);
        }
        if lock_tables {
            let name = name(&witness)?;
            let lock = transaction
                .prepare(
                    &format!("LOCK TABLE ONLY {name} IN SHARE UPDATE EXCLUSIVE MODE"),
                    &[],
                    deadline,
                )
                .await?;
            transaction.execute(&lock, &[], deadline).await?;
        }
        if fingerprint(transaction, table.schema, table.table, deadline)
            .await?
            .as_ref()
            != Some(&witness)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn malformed() -> DriverFailure {
    failure(
        DriverFailureCode::InvalidConfiguration,
        DriverStage::BeforeRequest,
    )
}

fn inadmissible() -> DriverFailure {
    failure(
        DriverFailureCode::InvalidConfiguration,
        DriverStage::BeforeRequest,
    )
}

fn witness_key(effect: &EffectId) -> Result<String, DriverFailure> {
    record_key(effect, false)
}

fn record_key(effect: &EffectId, column: bool) -> Result<String, DriverFailure> {
    if effect.as_str().starts_with("migra.created-table.")
        || effect.as_str().starts_with("migra.added-column.")
    {
        return Err(malformed());
    }
    let kind = if column {
        "migra.added-column"
    } else {
        "migra.created-table"
    };
    Ok(format!(
        "{kind}.{}",
        &migra_contracts::codec::sha256(effect.as_str().as_bytes()).0[7..]
    ))
}

async fn fingerprint(
    transaction: &mut PgTransaction<'_>,
    schema: &str,
    table: &str,
    deadline: Instant,
) -> Result<Option<CreatedTableWitness>, DriverFailure> {
    let statement = transaction
        .prepare(FINGERPRINT, &[Type::TEXT, Type::TEXT], deadline)
        .await?;
    let reply = transaction
        .query(
            &statement,
            &[&schema, &table],
            QueryLimits {
                rows: 1,
                cell_bytes: 128,
                total_bytes: 512,
            },
            deadline,
        )
        .await?;
    match reply.rows() {
        [] => Ok(None),
        [values] => {
            let [
                QueryValue::Int64(oid),
                QueryValue::Int64(node),
                QueryValue::Text(catalog_transaction),
                QueryValue::Bytes(digest),
            ] = values.as_slice()
            else {
                return Err(malformed());
            };
            if digest.len() != 32 || *oid <= 0 || *node <= 0 {
                return Err(malformed());
            }
            let fingerprint = format!(
                "sha256:{}",
                digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            );
            Ok(Some(CreatedTableWitness {
                schema: schema.into(),
                table: table.into(),
                oid: u32::try_from(*oid).map_err(|_| malformed())?,
                storage_node: u32::try_from(*node).map_err(|_| malformed())?,
                catalog_transaction: catalog_transaction.clone(),
                fingerprint: migra_contracts::Digest(fingerprint),
            }))
        }
        _ => Err(malformed()),
    }
}

impl PgSession {
    pub async fn inspect_absent_column(
        &mut self,
        expected: ScopedLedgerTarget<'_>,
        authority: &AuthorityIdentity,
        revision: i64,
        relation: (&str, &str),
        column: &str,
        deadline: Instant,
    ) -> Result<Option<AbsentColumnWitness>, DriverFailure> {
        let (schema, table) = relation;
        if !expected.schemas.iter().any(|scope| scope == schema)
            || !expected.absent_relations.is_empty()
        {
            return Err(inadmissible());
        }
        let pid = self.facts().backend_pid;
        let mut transaction = self.transaction(mode(true), deadline).await?;
        let AuthorityMetadataObservation::Found(metadata) =
            observe_metadata(&mut transaction, deadline).await?
        else {
            return Ok(None);
        };
        if metadata.revision != revision
            || !scoped_authority_matches(
                &mut transaction,
                pid,
                &metadata,
                authority,
                &expected,
                false,
                deadline,
            )
            .await?
        {
            return Ok(None);
        }
        let witness = match fingerprint(&mut transaction, schema, table, deadline).await? {
            Some(relation)
                if column_absent(&mut transaction, relation.oid, column, deadline).await? =>
            {
                Some(AbsentColumnWitness {
                    relation,
                    column: column.into(),
                })
            }
            _ => None,
        };
        transaction.commit(deadline).await.map_err(end_error)?;
        Ok(witness)
    }
    pub async fn inspect_original_tables(
        &mut self,
        original: &[OriginalTable<'_>],
        deadline: Instant,
    ) -> Result<bool, DriverFailure> {
        let mut transaction = self.transaction(mode(true), deadline).await?;
        let result = verify_original_tables(&mut transaction, original, false, deadline).await?;
        transaction.commit(deadline).await.map_err(end_error)?;
        Ok(result)
    }
    pub async fn inspect_original_empty_table(
        &mut self,
        expected: &CreatedTableWitness,
        deadline: Instant,
    ) -> Result<bool, DriverFailure> {
        self.inspect_reverse(&ReverseWitness::Table(expected.clone()), deadline)
            .await
    }

    pub async fn inspect_reverse(
        &mut self,
        expected: &ReverseWitness,
        deadline: Instant,
    ) -> Result<bool, DriverFailure> {
        let mut transaction = self.transaction(mode(true), deadline).await?;
        let relation = expected.relation();
        let table = name(relation)?;
        let matched = fingerprint(
            &mut transaction,
            &relation.schema,
            &relation.table,
            deadline,
        )
        .await?
        .as_ref()
            == Some(relation)
            && empty(&mut transaction, &table, expected.column(), deadline).await?;
        transaction.commit(deadline).await.map_err(end_error)?;
        Ok(matched)
    }
    pub async fn observe_created_table(
        &mut self,
        authority: &AuthorityIdentity,
        run: &RunId,
        effect: &EffectId,
        deadline: Instant,
    ) -> Result<Option<CreatedTableWitness>, BootstrapFailure> {
        match self
            .observe_reverse_witness(authority, run, effect, false, deadline)
            .await?
        {
            Some(ReverseWitness::Table(witness)) => Ok(Some(witness)),
            None => Ok(None),
            _ => Err(BootstrapFailure::Driver(malformed())),
        }
    }

    pub async fn observe_reverse_witness(
        &mut self,
        authority: &AuthorityIdentity,
        run: &RunId,
        effect: &EffectId,
        column: bool,
        deadline: Instant,
    ) -> Result<Option<ReverseWitness>, BootstrapFailure> {
        let id = StandardScalars
            .identity(record_key(effect, column).map_err(BootstrapFailure::Driver)?)
            .map_err(|_| BootstrapFailure::Driver(malformed()))?;
        match self
            .read_ledger_record(
                authority,
                &LedgerRecordKey::Effect {
                    run_id: run.clone(),
                    effect_id: id,
                },
                deadline,
            )
            .await?
        {
            LedgerRecordObservation::Found { record, .. } => {
                let witness = if column {
                    serde_json::from_slice(&record).map(ReverseWitness::Column)
                } else {
                    serde_json::from_slice(&record).map(ReverseWitness::Table)
                };
                witness
                    .map(Some)
                    .map_err(|_| BootstrapFailure::Driver(malformed()))
            }
            LedgerRecordObservation::AbsentCurrentIndex { .. } => Ok(None),
            _ => Err(BootstrapFailure::Driver(inadmissible())),
        }
    }
}

impl PreparedLedgerMutation<'_> {
    pub(super) async fn remember_schema_witness(
        &mut self,
        schema: &str,
        table: &str,
        column: Option<&str>,
        required: bool,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        if let Some(error) = &self.execution_failure {
            return Err(error.clone());
        }
        let result = self
            .remember_table(schema, table, column, required, deadline)
            .await;
        if let Err(error) = &result {
            self.execution_failure = Some(error.clone());
        }
        result
    }

    async fn remember_table(
        &mut self,
        schema: &str,
        table: &str,
        column: Option<&str>,
        required: bool,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        let LedgerRecordKey::Effect { run_id, effect_id } = &self.original.key else {
            return Err(malformed());
        };
        let key = record_key(effect_id, column.is_some())?;
        let transaction = &mut self.transaction.transaction;
        let Some(witness) = fingerprint(transaction, schema, table, deadline).await? else {
            if required {
                return Err(malformed());
            }
            return Ok(());
        };
        let record = match column {
            Some(column) => ReverseWitness::Column(AddedColumnWitness {
                relation: witness,
                column: column.into(),
            }),
            None => ReverseWitness::Table(witness),
        }
        .bytes()?;
        let statement = transaction
            .prepare(
                INSERT_RECORD,
                &[Type::TEXT, Type::TEXT, Type::TEXT, Type::BYTEA],
                deadline,
            )
            .await?;
        let inserted = transaction
            .execute(
                &statement,
                &[&"effect", &run_id.as_str(), &key, &record],
                deadline,
            )
            .await?;
        if inserted.affected_rows != 1 {
            return Err(malformed());
        }
        Ok(())
    }

    pub async fn drop_original_empty_table(
        &mut self,
        expected: &CreatedTableWitness,
        run: &RunId,
        effect: &EffectId,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        self.reverse_schema(
            &ReverseWitness::Table(expected.clone()),
            run,
            effect,
            deadline,
        )
        .await
    }

    pub async fn reverse_schema(
        &mut self,
        expected: &ReverseWitness,
        run: &RunId,
        effect: &EffectId,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        if let Some(error) = &self.execution_failure {
            return Err(error.clone());
        }
        if !matches!(&self.schema_reverse, Some((admitted, false)) if admitted == expected) {
            let error = inadmissible();
            self.execution_failure = Some(error.clone());
            return Err(error);
        }
        let result = self
            .drop_original_table(expected, run, effect, deadline)
            .await;
        if let Err(error) = &result {
            self.execution_failure = Some(error.clone());
        } else if let Some((_, performed)) = &mut self.schema_reverse {
            *performed = true;
        }
        result
    }

    async fn drop_original_table(
        &mut self,
        expected: &ReverseWitness,
        run: &RunId,
        effect: &EffectId,
        deadline: Instant,
    ) -> Result<(), DriverFailure> {
        let key = record_key(effect, expected.column().is_some())?;
        let relation = expected.relation();
        let name = name(relation)?;
        let transaction = &mut self.transaction.transaction;
        let statement = transaction
            .prepare(
                OBSERVE_RECORD,
                &[Type::TEXT, Type::TEXT, Type::TEXT],
                deadline,
            )
            .await?;
        let observed = transaction
            .query(
                &statement,
                &[&"effect", &run.as_str(), &key],
                READ_LIMITS,
                deadline,
            )
            .await?;
        let (_, evidence) = current_record(observed.into_rows())?.ok_or_else(inadmissible)?;
        if evidence != expected.bytes()? {
            return Err(inadmissible());
        }
        let lock = transaction
            .prepare(
                &format!("LOCK TABLE ONLY {name} IN ACCESS EXCLUSIVE MODE"),
                &[],
                deadline,
            )
            .await?;
        transaction.execute(&lock, &[], deadline).await?;
        if fingerprint(transaction, &relation.schema, &relation.table, deadline)
            .await?
            .as_ref()
            != Some(relation)
        {
            return Err(inadmissible());
        }
        if !empty(transaction, &name, expected.column(), deadline).await? {
            return Err(inadmissible());
        }
        let sql = match expected.column() {
            Some(column) => {
                let column = Identifier::new(column.to_owned())
                    .map_err(|_| malformed())?
                    .quoted();
                format!("ALTER TABLE ONLY {name} DROP COLUMN {column} RESTRICT")
            }
            None => format!("DROP TABLE {name} RESTRICT"),
        };
        let drop = transaction.prepare(&sql, &[], deadline).await?;
        transaction.execute(&drop, &[], deadline).await?;
        Ok(())
    }
}

fn name(expected: &CreatedTableWitness) -> Result<String, DriverFailure> {
    Ok(QualifiedName {
        schema: Identifier::new(expected.schema.clone()).map_err(|_| malformed())?,
        name: Identifier::new(expected.table.clone()).map_err(|_| malformed())?,
    }
    .quoted())
}

async fn empty(
    transaction: &mut PgTransaction<'_>,
    name: &str,
    column: Option<&str>,
    deadline: Instant,
) -> Result<bool, DriverFailure> {
    let some_rows = match column {
        Some(column) => {
            let column = Identifier::new(column.to_owned())
                .map_err(|_| malformed())?
                .quoted();
            format!("SELECT EXISTS (SELECT 1 FROM ONLY {name} WHERE {column} IS NOT NULL LIMIT 1)")
        }
        None => format!("SELECT EXISTS (SELECT 1 FROM ONLY {name} LIMIT 1)"),
    };
    let probe = transaction.prepare(&some_rows, &[], deadline).await?;
    let occupied = transaction
        .query(
            &probe,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 16,
                total_bytes: 512,
            },
            deadline,
        )
        .await?;
    match occupied.rows() {
        [row] => match row.as_slice() {
            [QueryValue::Boolean(occupied)] => Ok(!occupied),
            _ => Err(malformed()),
        },
        _ => Err(malformed()),
    }
}
