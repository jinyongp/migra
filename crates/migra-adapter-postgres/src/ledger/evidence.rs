//! What the database keeps of the runs that changed it, so that any Migra home
//! can continue it. A run keeps its own record under its ID and the documents
//! that record names, each once, under their digests. Both are rows of the
//! `run` namespace, committed with the effect. Their meaning belongs to the
//! caller, which checks every digest on the way back.
use super::*;
use std::collections::HashSet;

const PAGE: usize = 65_536;
const EFFECTS: &str = r#"SELECT DISTINCT id_left FROM "_migra"."records"
 WHERE namespace = 'effect' AND id_left > $1 ORDER BY id_left LIMIT 65536"#;
const RUNS: &str = r#"SELECT id_left FROM "_migra"."records"
 WHERE namespace = 'run' AND id_right = '' AND id_left > $1 ORDER BY id_left LIMIT 65536"#;
const DOCUMENTS: &str = r#"SELECT DISTINCT id_left FROM "_migra"."records"
 WHERE namespace = 'run' AND id_right <> '' AND id_left > $1 ORDER BY id_left LIMIT 65536"#;
const RECORDED: &str = r#"SELECT id_left, id_right, record FROM "_migra"."records"
 WHERE namespace = 'run' AND id_right = '' AND id_left = ANY($1) ORDER BY id_left LIMIT 7"#;
/// The receipt of an effect, and what it recorded to be undone by.
const EFFECTS_OF: &str = r#"SELECT id_left, id_right, record FROM "_migra"."records"
 WHERE namespace = 'effect' AND id_left = ANY($1) ORDER BY id_left, id_right LIMIT 15"#;
const PARTS: &str = r#"SELECT id_left, id_right, record FROM "_migra"."records"
 WHERE namespace = 'run' AND id_left = ANY($1) AND id_right <> '' AND (id_left, id_right) > ($2, $3) ORDER BY id_left, id_right LIMIT 15"#;
const INSERT: &str = r#"INSERT INTO "_migra"."records" (namespace, id_left, id_right, revision, record)
 SELECT 'run', row.* FROM (SELECT unnest($1::text[]), unnest($2::text[]), 1, unnest($3::bytea[])) row ON CONFLICT DO NOTHING"#;
/// Bodies sent with one statement.
const BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Records of runs and the documents they name, dependencies first.
#[derive(Default)]
pub struct RunEvidence {
    pub runs: Vec<(String, Vec<u8>)>,
    pub documents: Vec<(String, Vec<u8>)>,
}

/// The runs that changed this database, as the database itself records them.
pub struct CommittedRuns {
    /// What the run that created the authority recorded. It has no effect.
    pub created: BootstrapMetadata,
    /// Every run with a committed effect.
    pub effects: Vec<String>,
    /// Every run whose own record is here.
    pub recorded: HashSet<String>,
}

pub struct RecordedRun {
    pub run: String,
    pub record: Vec<u8>,
    /// What the run committed, by the ID that its record names. The receipt is
    /// under the run's effect. The run that created the authority has nothing.
    pub effects: Vec<(String, Vec<u8>)>,
}

fn limits(rows: usize) -> QueryLimits {
    QueryLimits {
        rows,
        cell_bytes: RECORD_LIMIT,
        total_bytes: 16 * 1024 * 1024,
    }
}

async fn names(
    transaction: &mut PgTransaction<'_>,
    sql: &str,
    deadline: Instant,
) -> Result<Vec<String>, DriverFailure> {
    let statement = transaction.prepare(sql, &[Type::TEXT], deadline).await?;
    let mut names = Vec::new();
    loop {
        let after = names.last().map_or("", String::as_str).to_owned();
        let rows = transaction
            .query(&statement, &[&after], limits(PAGE), deadline)
            .await?
            .into_rows();
        let more = rows.len() == PAGE;
        for row in rows {
            let Ok([QueryValue::Text(name)]) = <[QueryValue; 1]>::try_from(row) else {
                return Err(invalid());
            };
            names.push(name);
        }
        if !more {
            return Ok(names);
        }
    }
}

async fn committed(
    transaction: &mut PgTransaction<'_>,
    created: BootstrapMetadata,
    deadline: Instant,
) -> Result<CommittedRuns, DriverFailure> {
    Ok(CommittedRuns {
        created,
        effects: names(transaction, EFFECTS, deadline).await?,
        recorded: (names(transaction, RUNS, deadline).await?)
            .into_iter()
            .collect(),
    })
}

pub(super) async fn keep(
    transaction: &mut PgTransaction<'_>,
    evidence: &RunEvidence,
    deadline: Instant,
) -> Result<(), DriverFailure> {
    if evidence.runs.is_empty() {
        return Ok(());
    }
    let statement = transaction
        .prepare(
            INSERT,
            &[Type::TEXT_ARRAY, Type::TEXT_ARRAY, Type::BYTEA_ARRAY],
            deadline,
        )
        .await?;
    let mut rows = Vec::new();
    for (name, body) in &evidence.documents {
        for (part, bytes) in body.chunks(RECORD_LIMIT).enumerate() {
            rows.push((name.as_str(), format!("{part:04}"), bytes));
        }
    }
    for (run, record) in &evidence.runs {
        rows.push((run.as_str(), String::new(), record.as_slice()));
    }
    if rows.iter().any(|(left, _, record)| {
        left.is_empty() || left.len() > 1024 || record.is_empty() || record.len() > RECORD_LIMIT
    }) {
        return Err(failure(
            DriverFailureCode::InvalidConfiguration,
            DriverStage::BeforeRequest,
        ));
    }
    let mut rest = rows.as_slice();
    while !rest.is_empty() {
        let mut bytes = 0;
        let count = (rest.iter())
            .take_while(|(_, _, record)| {
                bytes += record.len();
                bytes <= BATCH_BYTES
            })
            .count();
        let batch;
        (batch, rest) = rest.split_at(count);
        let left: Vec<_> = batch.iter().map(|(left, _, _)| *left).collect();
        let right: Vec<_> = batch.iter().map(|(_, right, _)| right.as_str()).collect();
        let records: Vec<_> = batch.iter().map(|(_, _, record)| *record).collect();
        transaction
            .execute(&statement, &[&left, &right, &records], deadline)
            .await?;
    }
    Ok(())
}

async fn recorded(
    transaction: &mut PgTransaction<'_>,
    runs: &[String],
    deadline: Instant,
) -> Result<Vec<RecordedRun>, DriverFailure> {
    let mut found: Vec<RecordedRun> = Vec::new();
    for page in runs.chunks(7) {
        for (run, _, record) in rows(transaction, RECORDED, page, 7, deadline).await? {
            found.push(RecordedRun {
                run,
                record,
                effects: vec![],
            });
        }
        // A run commits its receipt and at most one record beside it.
        let effects = rows(transaction, EFFECTS_OF, page, 15, deadline).await?;
        if effects.len() == 15 {
            return Err(invalid());
        }
        for (run, effect, record) in effects {
            if let Some(found) = found.iter_mut().find(|found| found.run == run) {
                found.effects.push((effect, record));
            }
        }
    }
    Ok(found)
}

async fn rows(
    transaction: &mut PgTransaction<'_>,
    sql: &str,
    runs: &[String],
    most: usize,
    deadline: Instant,
) -> Result<Vec<(String, String, Vec<u8>)>, DriverFailure> {
    let statement = transaction
        .prepare(sql, &[Type::TEXT_ARRAY], deadline)
        .await?;
    let reply = transaction
        .query(&statement, &[&runs], limits(most), deadline)
        .await?;
    (reply.into_rows().into_iter())
        .map(|row| match <[QueryValue; 3]>::try_from(row) {
            Ok(
                [
                    QueryValue::Text(left),
                    QueryValue::Text(right),
                    QueryValue::Bytes(record),
                ],
            ) => Ok((left, right, record)),
            _ => Err(invalid()),
        })
        .collect()
}

async fn documents(
    transaction: &mut PgTransaction<'_>,
    names: &[String],
    deadline: Instant,
) -> Result<Vec<(String, Vec<u8>)>, DriverFailure> {
    let statement = transaction
        .prepare(PARTS, &[Type::TEXT_ARRAY, Type::TEXT, Type::TEXT], deadline)
        .await?;
    let mut found: Vec<(String, Vec<u8>)> = Vec::new();
    let mut after = (String::new(), String::new());
    loop {
        let rows = transaction
            .query(
                &statement,
                &[&names, &after.0, &after.1],
                limits(15),
                deadline,
            )
            .await?
            .into_rows();
        let more = rows.len() == 15;
        for row in rows {
            let Ok(
                [
                    QueryValue::Text(name),
                    QueryValue::Text(part),
                    QueryValue::Bytes(bytes),
                ],
            ) = <[QueryValue; 3]>::try_from(row)
            else {
                return Err(invalid());
            };
            match found.last_mut() {
                Some((last, body)) if *last == name => body.extend(bytes),
                _ => found.push((name.clone(), bytes)),
            }
            after = (name, part);
        }
        if !more {
            return Ok(found);
        }
    }
}

impl PgSession {
    /// Nothing when this database has no authority, or when its authority
    /// names another database, as in a restored copy.
    pub async fn committed_runs(
        &mut self,
        endpoint: &Endpoint,
        deadline: Instant,
    ) -> Result<Option<CommittedRuns>, BootstrapFailure> {
        let pid = self.facts().backend_pid;
        let mut transaction =
            (self.transaction(mode(true), deadline).await).map_err(BootstrapFailure::Driver)?;
        let found = async {
            let AuthorityMetadataObservation::Found(metadata) =
                observe_metadata(&mut transaction, deadline).await?
            else {
                return Ok(None);
            };
            let actual = physical_identity(&mut transaction, endpoint, pid, deadline).await?;
            if actual != metadata.bootstrap.physical_target_id {
                return Ok(None);
            }
            (committed(&mut transaction, metadata.bootstrap, deadline).await).map(Some)
        }
        .await
        .map_err(BootstrapFailure::Driver)?;
        (transaction.commit(deadline).await).map_err(BootstrapFailure::Finalization)?;
        Ok(found)
    }

    /// The records of `runs`. A run whose record is not here is left out.
    pub async fn recorded_runs(
        &mut self,
        runs: &[String],
        deadline: Instant,
    ) -> Result<Vec<RecordedRun>, BootstrapFailure> {
        let mut transaction =
            (self.transaction(mode(true), deadline).await).map_err(BootstrapFailure::Driver)?;
        let found =
            (recorded(&mut transaction, runs, deadline).await).map_err(BootstrapFailure::Driver)?;
        (transaction.commit(deadline).await).map_err(BootstrapFailure::Finalization)?;
        Ok(found)
    }

    /// The documents kept under `names`. A name that is not here is left out.
    pub async fn kept_documents(
        &mut self,
        names: &[String],
        deadline: Instant,
    ) -> Result<Vec<(String, Vec<u8>)>, BootstrapFailure> {
        let mut transaction =
            (self.transaction(mode(true), deadline).await).map_err(BootstrapFailure::Driver)?;
        let found = (documents(&mut transaction, names, deadline).await)
            .map_err(BootstrapFailure::Driver)?;
        (transaction.commit(deadline).await).map_err(BootstrapFailure::Finalization)?;
        Ok(found)
    }
}

impl DatabaseGuard {
    /// The committed runs, and the names of the documents already here, while
    /// no other Migra writer can add to them. The guarded change checks which
    /// database this is.
    pub async fn kept_runs(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<(CommittedRuns, HashSet<String>)>, BootstrapFailure> {
        let mut transaction =
            (self.transaction(mode(true), deadline).await).map_err(BootstrapFailure::Driver)?;
        let found = async {
            let AuthorityMetadataObservation::Found(metadata) =
                transaction.observe_metadata(deadline).await?
            else {
                return Ok(None);
            };
            let transaction = &mut transaction.transaction;
            let runs = committed(transaction, metadata.bootstrap, deadline).await?;
            let documents = names(transaction, DOCUMENTS, deadline).await?;
            Ok(Some((runs, documents.into_iter().collect())))
        }
        .await
        .map_err(BootstrapFailure::Driver)?;
        (transaction.commit(deadline).await).map_err(BootstrapFailure::Finalization)?;
        Ok(found)
    }
}
