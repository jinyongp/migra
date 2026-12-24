//! Original-session database-wide writer exclusion. The owning adapter must
//! separately admit the actual dedicated-session topology, current authorization
//! and physical target authority; observing a PID or lock is insufficient.
use crate::{driver::*, sql::GeneratedStatement};
use std::time::Instant;

// Shared by every migra managed scope/profile in this database. Do not derive
// this from environment/worktree/schema/driver names or make it configurable.
const ACQUIRE: &str =
    "SELECT pg_catalog.pg_try_advisory_lock(1296648018, 1), pg_catalog.pg_backend_pid()";
const RELEASE: &str =
    "SELECT pg_catalog.pg_advisory_unlock(1296648018, 1), pg_catalog.pg_backend_pid()";
const CHECK: &str = "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE locktype = 'advisory' AND pid = pg_catalog.pg_backend_pid() AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()) AND classid = 1296648018::pg_catalog.oid AND objid = 1::pg_catalog.oid AND objsubid = 2 AND mode = 'ExclusiveLock' AND granted), pg_catalog.pg_backend_pid()";
const LIMITS: QueryLimits = QueryLimits {
    rows: 1,
    cell_bytes: 8,
    total_bytes: 1024,
};

pub struct DatabaseGuard {
    session: PgSession,
    backend_pid: i32,
}
/// An acknowledgement for this original lock only, not a target/effect receipt.
pub struct GuardReleased {
    backend_pid: i32,
}
impl GuardReleased {
    pub fn backend_pid(&self) -> i32 {
        self.backend_pid
    }
}

fn invalid() -> DriverFailure {
    DriverFailure {
        code: DriverFailureCode::InvalidReply,
        stage: DriverStage::Executing,
        sqlstate: None,
    }
}
fn lock_reply(rows: &[Vec<QueryValue>], expected_pid: i32) -> Result<bool, DriverFailure> {
    match rows {
        [row] => match row.as_slice() {
            [QueryValue::Boolean(held), QueryValue::Int32(pid)]
                if *pid > 0 && *pid == expected_pid =>
            {
                Ok(*held)
            }
            _ => Err(invalid()),
        },
        _ => Err(invalid()),
    }
}
impl DatabaseGuard {
    /// A fresh owned driver session is consumed; it is never exposed for raw
    /// SQL/native scripts or returned to a pool while holding this guard.
    /// An empty result records a negative lock reply from this session.
    pub async fn acquire(
        mut session: PgSession,
        deadline: Instant,
    ) -> Result<Option<Self>, DriverFailure> {
        session.admit_fresh_guard()?;
        let backend_pid = session.facts().backend_pid;
        let statement = session.prepare(ACQUIRE, &[], deadline).await?;
        let reply = session.query(&statement, &[], LIMITS, deadline).await?;
        if lock_reply(reply.rows(), backend_pid)? {
            Ok(Some(Self {
                session,
                backend_pid,
            }))
        } else {
            Ok(None)
        }
    }
    pub fn facts(&self) -> ServerSessionFacts {
        self.session.facts()
    }
    async fn check_session(&mut self, deadline: Instant) -> Result<(), DriverFailure> {
        let statement = self.session.prepare(CHECK, &[], deadline).await?;
        let reply = self
            .session
            .query(&statement, &[], LIMITS, deadline)
            .await?;
        match lock_reply(reply.rows(), self.backend_pid) {
            Ok(true) => Ok(()),
            _ => {
                self.session.invalidate();
                Err(invalid())
            }
        }
    }
    /// Concurrent index statements require this explicit nontransactional path.
    /// Success still is not an atomic effect+receipt or permission to redispatch.
    pub async fn execute_schema_outside_transaction(
        &mut self,
        statement: &GeneratedStatement,
        deadline: Instant,
    ) -> Result<StatementReply, DriverFailure> {
        if !statement.requires_autocommit() {
            return Err(DriverFailure {
                code: DriverFailureCode::InvalidConfiguration,
                stage: DriverStage::BeforeRequest,
                sqlstate: None,
            });
        }
        self.check_session(deadline).await?;
        let prepared = self.session.prepare(statement.sql(), &[], deadline).await?;
        let reply = self.session.execute(&prepared, &[], deadline).await?;
        self.check_session(deadline).await.map_err(|mut failure| {
            // The schema request already returned. Failure of the following
            // guard observation cannot claim that request was never dispatched.
            self.session.invalidate();
            failure.stage = DriverStage::Executing;
            failure
        })?;
        Ok(reply)
    }
    pub async fn transaction(
        &mut self,
        mode: TransactionMode,
        deadline: Instant,
    ) -> Result<GuardedTransaction<'_>, DriverFailure> {
        let mut transaction = self.session.transaction(mode, deadline).await?;
        check(&mut transaction, self.backend_pid, deadline).await?;
        Ok(GuardedTransaction {
            transaction,
            backend_pid: self.backend_pid,
        })
    }
    pub async fn release(mut self, deadline: Instant) -> Result<GuardReleased, DriverFailure> {
        // Check before unlock; a missing/foreign lock never becomes a confirmed
        // release. Every error consumes and drops this original connection.
        let statement = self.session.prepare(CHECK, &[], deadline).await?;
        let reply = self
            .session
            .query(&statement, &[], LIMITS, deadline)
            .await?;
        if !lock_reply(reply.rows(), self.backend_pid)? {
            return Err(invalid());
        }
        let statement = self.session.prepare(RELEASE, &[], deadline).await?;
        let reply = self
            .session
            .query(&statement, &[], LIMITS, deadline)
            .await?;
        if !lock_reply(reply.rows(), self.backend_pid)? {
            return Err(invalid());
        }
        Ok(GuardReleased {
            backend_pid: self.backend_pid,
        })
    }
}
async fn check(
    transaction: &mut PgTransaction<'_>,
    backend_pid: i32,
    deadline: Instant,
) -> Result<(), DriverFailure> {
    let statement = transaction.prepare(CHECK, &[], deadline).await?;
    let reply = transaction.query(&statement, &[], LIMITS, deadline).await?;
    if !lock_reply(reply.rows(), backend_pid)? {
        return Err(invalid());
    }
    Ok(())
}
/// No raw statement API: managed schema commands retain the original guard
/// borrow. Abandonment poisons its session through the owned transaction fence.
pub struct GuardedTransaction<'a> {
    pub(crate) transaction: PgTransaction<'a>,
    backend_pid: i32,
}
impl GuardedTransaction<'_> {
    /// Whether the session still keeps other Migra writers out.
    pub(crate) async fn holds(&mut self, deadline: Instant) -> Result<bool, DriverFailure> {
        let statement = self.transaction.prepare(CHECK, &[], deadline).await?;
        let reply = self
            .transaction
            .query(&statement, &[], LIMITS, deadline)
            .await?;
        lock_reply(reply.rows(), self.backend_pid)
    }
    pub async fn execute_schema(
        &mut self,
        statement: &GeneratedStatement,
        deadline: Instant,
    ) -> Result<StatementReply, DriverFailure> {
        statement.require_transactional()?;
        if let Err(failure) = check(&mut self.transaction, self.backend_pid, deadline).await {
            self.transaction.invalidate();
            return Err(failure);
        }
        self.transaction.execute_schema(statement, deadline).await
    }
    pub async fn commit(
        mut self,
        deadline: Instant,
    ) -> Result<TransactionEndReply, TransactionEndFailure> {
        if let Err(failure) = check(&mut self.transaction, self.backend_pid, deadline).await {
            return Err(TransactionEndFailure::NotSent {
                command: TransactionEndCommand::Commit,
                failure,
            });
        }
        self.transaction.commit(deadline).await
    }
    pub async fn rollback(
        self,
        deadline: Instant,
    ) -> Result<TransactionEndReply, TransactionEndFailure> {
        self.transaction.rollback(deadline).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_original_positive_backend_reply_can_confirm_a_lock() {
        assert!(
            lock_reply(
                &[vec![QueryValue::Boolean(true), QueryValue::Int32(17)]],
                17
            )
            .unwrap()
        );
        assert!(
            !lock_reply(
                &[vec![QueryValue::Boolean(false), QueryValue::Int32(17)]],
                17
            )
            .unwrap()
        );
        for rows in [
            vec![],
            vec![vec![QueryValue::Boolean(true)]],
            vec![vec![QueryValue::Boolean(true), QueryValue::Int32(18)]],
            vec![vec![QueryValue::Null, QueryValue::Int32(17)]],
            vec![vec![QueryValue::Boolean(true), QueryValue::Int32(0)]],
        ] {
            assert_eq!(
                lock_reply(&rows, 17).unwrap_err().code,
                DriverFailureCode::InvalidReply
            );
        }
    }
    #[test]
    fn all_guard_paths_share_the_database_wide_nonconfigurable_namespace() {
        for sql in [ACQUIRE, RELEASE, CHECK] {
            assert!(sql.contains("1296648018"));
            assert!(!sql.contains('$'));
            assert!(sql.contains("pg_backend_pid()"));
        }
        assert!(CHECK.contains("objsubid = 2"));
        assert!(CHECK.contains("mode = 'ExclusiveLock' AND granted"));
    }
}
