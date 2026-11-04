//! Owned transaction protocol within the same original connection. Only the
//! adapter's registered generated statements belong on its managed effect path;
//! this transport cannot classify arbitrary SQL as safe for an atomic group.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionIsolation {
    ReadCommitted,
    RepeatableRead,
    Serializable,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionMode {
    pub isolation: TransactionIsolation,
    pub read_only: bool,
    pub deferrable: bool,
}
impl TransactionMode {
    pub fn validate(&self) -> Result<(), DriverFailure> {
        if self.deferrable
            && (!self.read_only || self.isolation != TransactionIsolation::Serializable)
        {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransactionEndCommand {
    Commit,
    Rollback,
}
/// A successful round trip for this finalization command only. PostgreSQL can
/// acknowledge COMMIT/ROLLBACK outside a transaction; this token alone is never
/// an atomic effect receipt, original transaction identity or no-effect proof.
pub struct TransactionEndReply {
    command: TransactionEndCommand,
}
impl TransactionEndReply {
    pub fn command(&self) -> TransactionEndCommand {
        self.command
    }
}
pub enum TransactionEndFailure {
    /// This finalization request was not sent. Prior unit effects remain owned
    /// by their original attempt; dropping the transaction still proves nothing.
    NotSent {
        command: TransactionEndCommand,
        failure: DriverFailure,
    },
    /// A typed server error, not a claim that external/business effects rolled back.
    Rejected {
        command: TransactionEndCommand,
        failure: DriverFailure,
    },
    Unknown {
        command: TransactionEndCommand,
        failure: DriverFailure,
    },
}
pub struct PgTransaction<'a> {
    // Drop order matters: invalidate the original session BEFORE upstream Drop
    // can queue its best-effort rollback. No queued cleanup is an acknowledgement.
    lifetime: Option<AttemptFence>,
    pub(super) transaction: Option<tokio_postgres::Transaction<'a>>,
    limits: DriverLimits,
    first_failure: Option<DriverFailure>,
}
impl PgSession {
    pub async fn transaction(
        &mut self,
        mode: TransactionMode,
        deadline: Instant,
    ) -> Result<PgTransaction<'_>, DriverFailure> {
        self.guard_eligible = false;
        mode.validate()?;
        let lifetime = self.fence(deadline)?;
        let isolation = match mode.isolation {
            TransactionIsolation::ReadCommitted => tokio_postgres::IsolationLevel::ReadCommitted,
            TransactionIsolation::RepeatableRead => tokio_postgres::IsolationLevel::RepeatableRead,
            TransactionIsolation::Serializable => tokio_postgres::IsolationLevel::Serializable,
        };
        let transaction = timeout_at(
            deadline.into(),
            self.client
                .build_transaction()
                .isolation_level(isolation)
                .read_only(mode.read_only)
                .deferrable(mode.deferrable)
                .start(),
        )
        .await
        .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Executing))?
        .map_err(|error| response_error(&lifetime.state, error, DriverStage::Executing))?;
        Ok(PgTransaction {
            lifetime: Some(lifetime),
            transaction: Some(transaction),
            limits: self.limits,
            first_failure: None,
        })
    }
}
impl PgTransaction<'_> {
    pub(crate) fn invalidate(&self) {
        if let Some(original) = &self.lifetime {
            poison(&original.state, &original.abort);
        }
    }
    pub fn first_failure(&self) -> Option<&DriverFailure> {
        self.first_failure.as_ref()
    }
    pub fn requires_rollback(&self) -> bool {
        self.first_failure.is_some()
    }
    pub(super) fn fence(&self, deadline: Instant) -> Result<AttemptFence, DriverFailure> {
        tokio::runtime::Handle::try_current()
            .map_err(|_| fail(DriverFailureCode::NoRuntime, DriverStage::BeforeRequest))?;
        let original = self.lifetime.as_ref().ok_or_else(|| {
            fail(
                DriverFailureCode::SessionUnavailable,
                DriverStage::BeforeRequest,
            )
        })?;
        if original.state.poisoned.load(Ordering::Acquire) || self.transaction.is_none() {
            return Err(fail(
                DriverFailureCode::SessionUnavailable,
                DriverStage::BeforeRequest,
            ));
        }
        if Instant::now() >= deadline {
            return Err(fail(
                DriverFailureCode::Deadline,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(AttemptFence {
            state: original.state.clone(),
            abort: original.abort.clone(),
            finished: false,
        })
    }
    pub(super) fn dispatchable(&self) -> Result<(), DriverFailure> {
        if self.first_failure.is_some() {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(())
    }
    pub(super) fn rejected(&mut self, failure: &DriverFailure, fence: AttemptFence) {
        if failure.code == DriverFailureCode::ServerRejected {
            // A definitive statement error leaves the connection available for
            // explicit ROLLBACK, but never for another business statement/COMMIT.
            self.first_failure.get_or_insert_with(|| failure.clone());
            fence.finish();
        }
        // Other errors keep the fence armed and poison this original session.
    }
    pub async fn prepare(
        &mut self,
        sql: &str,
        types: &[Type],
        deadline: Instant,
    ) -> Result<PreparedStatement, DriverFailure> {
        self.dispatchable()?;
        if sql.len() > self.limits.statement_bytes || types.len() > self.limits.parameters {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::BeforeRequest,
            ));
        }
        if sql.is_empty() || sql.contains('\0') || types.iter().any(|kind| *kind == Type::UNKNOWN) {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        let fence = self.fence(deadline)?;
        let transaction = self
            .transaction
            .as_ref()
            .expect("admitted live transaction");
        let statement =
            match timeout_at(deadline.into(), transaction.prepare_typed(sql, types)).await {
                Ok(Ok(value)) => value,
                Ok(Err(error)) => {
                    let failure = response_error(&fence.state, error, DriverStage::Preparing);
                    self.rejected(&failure, fence);
                    return Err(failure);
                }
                Err(_) => return Err(fail(DriverFailureCode::Deadline, DriverStage::Preparing)),
            };
        if statement.columns().len() > self.limits.columns {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::Preparing,
            ));
        }
        if statement.params() != types {
            return Err(fail(
                DriverFailureCode::InvalidReply,
                DriverStage::Preparing,
            ));
        }
        let state = fence.state.clone();
        fence.finish();
        Ok(PreparedStatement { statement, state })
    }
    pub async fn execute(
        &mut self,
        statement: &PreparedStatement,
        parameters: &[&(dyn ToSql + Sync)],
        deadline: Instant,
    ) -> Result<StatementReply, DriverFailure> {
        self.dispatchable()?;
        let original = self.lifetime.as_ref().ok_or_else(|| {
            fail(
                DriverFailureCode::SessionUnavailable,
                DriverStage::BeforeRequest,
            )
        })?;
        if !Arc::ptr_eq(&statement.state, &original.state) {
            return Err(fail(
                DriverFailureCode::ForeignStatement,
                DriverStage::BeforeRequest,
            ));
        }
        if parameters.len() != statement.statement.params().len()
            || !statement.statement.columns().is_empty()
        {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        let fence = self.fence(deadline)?;
        let transaction = self
            .transaction
            .as_ref()
            .expect("admitted live transaction");
        let affected_rows = match timeout_at(
            deadline.into(),
            transaction.execute(&statement.statement, parameters),
        )
        .await
        {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                let failure = response_error(&fence.state, error, DriverStage::Executing);
                self.rejected(&failure, fence);
                return Err(failure);
            }
            Err(_) => return Err(fail(DriverFailureCode::Deadline, DriverStage::Executing)),
        };
        fence.finish();
        Ok(StatementReply { affected_rows })
    }
    pub async fn commit(
        self,
        deadline: Instant,
    ) -> Result<TransactionEndReply, TransactionEndFailure> {
        let command = TransactionEndCommand::Commit;
        if let Some(failure) = self.first_failure.clone() {
            return Err(TransactionEndFailure::NotSent { command, failure });
        }
        self.finish(command, deadline).await
    }
    pub async fn rollback(
        self,
        deadline: Instant,
    ) -> Result<TransactionEndReply, TransactionEndFailure> {
        self.finish(TransactionEndCommand::Rollback, deadline).await
    }
    async fn finish(
        mut self,
        command: TransactionEndCommand,
        deadline: Instant,
    ) -> Result<TransactionEndReply, TransactionEndFailure> {
        let fence = self
            .fence(deadline)
            .map_err(|failure| TransactionEndFailure::NotSent { command, failure })?;
        let transaction = self.transaction.take().expect("admitted live transaction");
        let result = match command {
            TransactionEndCommand::Commit => {
                timeout_at(deadline.into(), transaction.commit()).await
            }
            TransactionEndCommand::Rollback => {
                timeout_at(deadline.into(), transaction.rollback()).await
            }
        };
        match result {
            Ok(Ok(())) => {
                fence.finish();
                self.lifetime
                    .take()
                    .expect("original lifetime fence")
                    .finish();
                Ok(TransactionEndReply { command })
            }
            Ok(Err(error)) => {
                let failure = response_error(&fence.state, error, DriverStage::Executing);
                if failure.code == DriverFailureCode::ServerRejected {
                    Err(TransactionEndFailure::Rejected { command, failure })
                } else {
                    Err(TransactionEndFailure::Unknown { command, failure })
                }
            }
            Err(_) => Err(TransactionEndFailure::Unknown {
                command,
                failure: fail(DriverFailureCode::Deadline, DriverStage::Executing),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_transaction_modes_do_not_claim_deferrable_when_the_server_would_ignore_it() {
        for isolation in [
            TransactionIsolation::ReadCommitted,
            TransactionIsolation::RepeatableRead,
            TransactionIsolation::Serializable,
        ] {
            for read_only in [false, true] {
                TransactionMode {
                    isolation,
                    read_only,
                    deferrable: false,
                }
                .validate()
                .unwrap();
                let selected = TransactionMode {
                    isolation,
                    read_only,
                    deferrable: true,
                }
                .validate();
                if isolation == TransactionIsolation::Serializable && read_only {
                    selected.unwrap();
                } else {
                    assert_eq!(
                        selected.unwrap_err(),
                        DriverFailure {
                            code: DriverFailureCode::InvalidConfiguration,
                            stage: DriverStage::BeforeRequest,
                            sqlstate: None
                        }
                    );
                }
            }
        }
    }
    #[test]
    fn a_rejected_statement_keeps_rollback_possible_but_drop_still_poisons_the_original_session() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let task = tokio::spawn(std::future::pending::<u8>());
            let state = Arc::new(SessionState::new());
            let original = AttemptFence { state: state.clone(), abort: task.abort_handle(), finished: false };
            // None is fixture-only: exercise the real owned lifecycle/error
            // method without creating a database or claiming a transaction.
            let mut transaction = PgTransaction { lifetime: Some(original), transaction: None,
                limits: DriverLimits { statement_bytes: 1024, parameters: 8, columns: 8,
                    response_frame_bytes: 65536, response_bytes: 1024 * 1024 }, first_failure: None };
            let failure = DriverFailure { code: DriverFailureCode::ServerRejected, stage: DriverStage::Executing, sqlstate: Some("23505".into()) };
            transaction.rejected(&failure, AttemptFence { state: state.clone(), abort: task.abort_handle(), finished: false });
            assert!(!state.poisoned.load(Ordering::Acquire));
            assert!(transaction.requires_rollback()); assert_eq!(transaction.first_failure(), Some(&failure));
            let rejected = transaction.prepare("SELECT 1", &[], Instant::now() + Duration::from_secs(1)).await;
            assert!(matches!(rejected, Err(DriverFailure { code: DriverFailureCode::InvalidConfiguration, stage: DriverStage::BeforeRequest, .. })));
            assert!(!state.poisoned.load(Ordering::Acquire));
            let result = transaction.commit(Instant::now() + Duration::from_secs(1)).await;
            assert!(matches!(result, Err(TransactionEndFailure::NotSent { command: TransactionEndCommand::Commit, failure: original }) if original == failure));
            assert!(state.poisoned.load(Ordering::Acquire)); assert!(task.await.unwrap_err().is_cancelled());
        });
    }
}
