//! Asks an operator's queries that have to return `true`.
//!
//! PostgreSQL has no statement that runs a query without any effect. A query
//! runs in a read-only transaction or savepoint that is rolled back, and is not
//! asked when a function it names can be volatile. Neither sees a volatile
//! function behind a view, an operator or a cast that only takes a session lock
//! or changes something outside the transaction.
use crate::{
    driver::{
        DriverFailure, DriverFailureCode, DriverStage, PgSession, PgTransaction, QueryLimits,
        QueryValue, TransactionIsolation, TransactionMode,
    },
    history::quoted,
    observation,
};
use migra_app::execution::{CheckAnswer, CheckQuery, Checks};
use std::time::{Duration, Instant};
use tokio_postgres::types::Type;

const ONE: QueryLimits = QueryLimits {
    rows: 1,
    cell_bytes: 64 * 1024,
    total_bytes: 128 * 1024,
};
const VOLATILE: &str = "SELECT EXISTS (SELECT FROM pg_catalog.pg_proc \
     WHERE proname = ANY($1) AND provolatile = 'v')";
const SEARCH_PATH: &str = "SELECT pg_catalog.set_config('search_path', $1, true)";
/// Kept free of the time an observation has, to end it in order.
const MARGIN: Duration = Duration::from_secs(1);

/// Look unqualified names up in `path` until the transaction ends.
pub(crate) async fn look_in(
    transaction: &mut PgTransaction<'_>,
    path: &[String],
    deadline: Instant,
) -> Result<(), DriverFailure> {
    let path: Vec<_> = path.iter().map(|name| quoted(name)).collect();
    let statement = transaction
        .prepare(SEARCH_PATH, &[Type::TEXT], deadline)
        .await?;
    transaction
        .query(&statement, &[&path.join(", ")], ONE, deadline)
        .await?;
    Ok(())
}

/// Ask `query` and leave the settings and, after a refusal, the failure of the
/// transaction to the caller. The server stops it after `limit` by itself.
async fn ask(
    transaction: &mut PgTransaction<'_>,
    query: &CheckQuery,
    path: &[String],
    limit: Duration,
    deadline: Instant,
) -> Result<CheckAnswer, DriverFailure> {
    let statement = transaction
        .prepare(VOLATILE, &[Type::TEXT_ARRAY], deadline)
        .await?;
    let reply = transaction
        .query(&statement, &[&query.functions], ONE, deadline)
        .await?;
    match reply.rows() {
        [row] if let [QueryValue::Boolean(volatile)] = row.as_slice() => {
            if *volatile {
                return Ok(CheckAnswer::VolatileFunction);
            }
        }
        _ => {
            return Err(DriverFailure {
                code: DriverFailureCode::InvalidReply,
                stage: DriverStage::Executing,
                sqlstate: None,
            });
        }
    }
    let timeout = format!("SET LOCAL statement_timeout = {}", limit.as_millis().max(1));
    for sql in ["SET LOCAL transaction_read_only = on", &timeout] {
        transaction.run(sql, deadline).await?;
    }
    look_in(transaction, path, deadline).await?;
    match transaction.ask(&query.sql, deadline).await {
        Err(failure) if failure.code == DriverFailureCode::ServerRejected => {
            Ok(CheckAnswer::Rejected(failure.sqlstate.unwrap_or_default()))
        }
        answer => answer,
    }
}

/// Ask within the transaction that changes the database. Any answer but `true`
/// has to roll it back.
pub(crate) async fn within(
    transaction: &mut PgTransaction<'_>,
    query: &CheckQuery,
    path: &[String],
    deadline: Instant,
) -> Result<CheckAnswer, DriverFailure> {
    transaction.run("SAVEPOINT migra_check", deadline).await?;
    // The client stops first. The server's limit is for one that is gone.
    let limit = deadline.saturating_duration_since(Instant::now()) + MARGIN;
    let answer = ask(transaction, query, path, limit, deadline).await?;
    if answer == CheckAnswer::True {
        for sql in [
            "ROLLBACK TO SAVEPOINT migra_check",
            "RELEASE SAVEPOINT migra_check",
        ] {
            transaction.run(sql, deadline).await?;
        }
    }
    Ok(answer)
}

/// Ask every check in a transaction of its own, as long as there is time.
pub(crate) async fn observe(
    session: &mut PgSession,
    checks: &Checks,
    deadline: Instant,
) -> Result<Vec<CheckAnswer>, DriverFailure> {
    let mode = TransactionMode {
        isolation: TransactionIsolation::ReadCommitted,
        read_only: true,
        deferrable: false,
    };
    let until = deadline.checked_sub(MARGIN).unwrap_or(deadline);
    let mut answers = vec![];
    for query in &checks.queries {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            answers.push(CheckAnswer::TimeLimit);
            continue;
        }
        let mut transaction = session.transaction(mode, deadline).await?;
        let answer = ask(&mut transaction, query, &checks.search_path, left, deadline).await?;
        let ended = transaction.rollback(deadline).await;
        ended.map_err(observation::finalize)?;
        answers.push(match answer {
            CheckAnswer::Rejected(code) if code == "57014" => CheckAnswer::TimeLimit,
            answer => answer,
        });
    }
    Ok(answers)
}
