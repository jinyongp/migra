//! Bounded, typed result collection. Values have no Debug/serialization escape;
//! they are observations, never authority or receipt attestations.
use super::*;
use futures_core::Stream;
use migra_app::execution::CheckAnswer;
use std::future::poll_fn;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueryLimits {
    pub rows: usize,
    pub cell_bytes: usize,
    pub total_bytes: usize,
}
impl QueryLimits {
    fn validate(self) -> Result<(), DriverFailure> {
        if self.rows > 65536
            || self.cell_bytes > 1024 * 1024
            || self.total_bytes > 16 * 1024 * 1024
            || self.cell_bytes > self.total_bytes
        {
            return Err(fail(
                DriverFailureCode::InvalidConfiguration,
                DriverStage::BeforeRequest,
            ));
        }
        Ok(())
    }
}
pub enum QueryValue {
    Null,
    Boolean(bool),
    Int16(i16),
    Int32(i32),
    Int64(i64),
    Text(String),
    Bytes(Vec<u8>),
}
pub struct QueryReply {
    rows: Vec<Vec<QueryValue>>,
}
impl QueryReply {
    pub fn rows(&self) -> &[Vec<QueryValue>] {
        &self.rows
    }
    pub fn into_rows(self) -> Vec<Vec<QueryValue>> {
        self.rows
    }
}
fn supported(kind: &Type) -> bool {
    matches!(
        *kind,
        Type::BOOL
            | Type::INT2
            | Type::INT4
            | Type::INT8
            | Type::TEXT
            | Type::VARCHAR
            | Type::BYTEA
    )
}
fn admit(
    statement: &PreparedStatement,
    parameters: usize,
    limits: QueryLimits,
) -> Result<(), DriverFailure> {
    limits.validate()?;
    if parameters != statement.statement.params().len()
        || statement.statement.columns().is_empty()
        || statement
            .statement
            .columns()
            .iter()
            .any(|c| !supported(c.type_()))
    {
        return Err(fail(
            DriverFailureCode::InvalidConfiguration,
            DriverStage::BeforeRequest,
        ));
    }
    Ok(())
}
struct Budget {
    limits: QueryLimits,
    rows: usize,
    bytes: usize,
}
impl Budget {
    fn row(&mut self, columns: usize) -> Result<(), DriverFailure> {
        if self.rows >= self.limits.rows {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::Executing,
            ));
        }
        // Include enum/vector bookkeeping, even for null/empty values.
        self.charge(
            columns
                .checked_mul(std::mem::size_of::<QueryValue>())
                .and_then(|n| n.checked_add(std::mem::size_of::<Vec<QueryValue>>()))
                .ok_or_else(|| fail(DriverFailureCode::BudgetExceeded, DriverStage::Executing))?,
        )?;
        self.rows += 1;
        Ok(())
    }
    fn charge(&mut self, bytes: usize) -> Result<(), DriverFailure> {
        let next = self
            .bytes
            .checked_add(bytes)
            .filter(|n| *n <= self.limits.total_bytes)
            .ok_or_else(|| fail(DriverFailureCode::BudgetExceeded, DriverStage::Executing))?;
        self.bytes = next;
        Ok(())
    }
    fn cell(&mut self, bytes: usize) -> Result<(), DriverFailure> {
        if bytes > self.limits.cell_bytes {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::Executing,
            ));
        }
        self.charge(bytes)
    }
}
async fn collect(
    stream: tokio_postgres::RowStream,
    state: &SessionState,
    limits: QueryLimits,
) -> Result<QueryReply, DriverFailure> {
    let mut stream = std::pin::pin!(stream);
    let mut budget = Budget {
        limits,
        rows: 0,
        bytes: 0,
    };
    let mut rows = Vec::new();
    while let Some(row) = poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
        let row = row.map_err(|e| response_error(state, e, DriverStage::Executing))?;
        budget.row(row.len())?;
        let mut values = Vec::with_capacity(row.len());
        for (index, column) in row.columns().iter().enumerate() {
            let scalar_bytes = match *column.type_() {
                Type::BOOL => 1,
                Type::INT2 => 2,
                Type::INT4 => 4,
                Type::INT8 => 8,
                _ => 0,
            };
            budget.cell(scalar_bytes)?;
            let invalid = |_| fail(DriverFailureCode::InvalidReply, DriverStage::Executing);
            let value = match *column.type_() {
                Type::BOOL => row
                    .try_get::<_, Option<bool>>(index)
                    .map_err(invalid)?
                    .map(QueryValue::Boolean),
                Type::INT2 => row
                    .try_get::<_, Option<i16>>(index)
                    .map_err(invalid)?
                    .map(QueryValue::Int16),
                Type::INT4 => row
                    .try_get::<_, Option<i32>>(index)
                    .map_err(invalid)?
                    .map(QueryValue::Int32),
                Type::INT8 => row
                    .try_get::<_, Option<i64>>(index)
                    .map_err(invalid)?
                    .map(QueryValue::Int64),
                Type::TEXT | Type::VARCHAR => {
                    match row.try_get::<_, Option<&str>>(index).map_err(invalid)? {
                        Some(value) => {
                            budget.cell(value.len())?;
                            Some(QueryValue::Text(value.to_owned()))
                        }
                        None => None,
                    }
                }
                Type::BYTEA => match row.try_get::<_, Option<&[u8]>>(index).map_err(invalid)? {
                    Some(value) => {
                        budget.cell(value.len())?;
                        Some(QueryValue::Bytes(value.to_vec()))
                    }
                    None => None,
                },
                _ => {
                    return Err(fail(
                        DriverFailureCode::InvalidReply,
                        DriverStage::Executing,
                    ));
                }
            };
            values.push(value.unwrap_or(QueryValue::Null));
        }
        rows.push(values);
    }
    Ok(QueryReply { rows })
}
impl PgSession {
    pub async fn query(
        &mut self,
        statement: &PreparedStatement,
        parameters: &[&(dyn ToSql + Sync)],
        limits: QueryLimits,
        deadline: Instant,
    ) -> Result<QueryReply, DriverFailure> {
        if !Arc::ptr_eq(&statement.state, &self.state) {
            return Err(fail(
                DriverFailureCode::ForeignStatement,
                DriverStage::BeforeRequest,
            ));
        }
        admit(statement, parameters.len(), limits)?;
        let fence = self.fence(deadline)?;
        let result = timeout_at(deadline.into(), async {
            let stream = self
                .client
                .query_raw(&statement.statement, parameters.iter().copied())
                .await
                .map_err(|e| response_error(&self.state, e, DriverStage::Executing))?;
            collect(stream, &self.state, limits).await
        })
        .await
        .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Executing))??;
        fence.finish();
        Ok(result)
    }
}
impl PgTransaction<'_> {
    pub async fn query(
        &mut self,
        statement: &PreparedStatement,
        parameters: &[&(dyn ToSql + Sync)],
        limits: QueryLimits,
        deadline: Instant,
    ) -> Result<QueryReply, DriverFailure> {
        self.dispatchable()?;
        let fence = self.fence(deadline)?;
        if !Arc::ptr_eq(&statement.state, &fence.state) {
            fence.finish();
            return Err(fail(
                DriverFailureCode::ForeignStatement,
                DriverStage::BeforeRequest,
            ));
        }
        if let Err(error) = admit(statement, parameters.len(), limits) {
            fence.finish();
            return Err(error);
        }
        let result = timeout_at(deadline.into(), async {
            let stream = self
                .transaction
                .as_ref()
                .expect("admitted live transaction")
                .query_raw(&statement.statement, parameters.iter().copied())
                .await
                .map_err(|e| response_error(&fence.state, e, DriverStage::Executing))?;
            collect(stream, &fence.state, limits).await
        })
        .await
        .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Executing))?;
        match result {
            Ok(reply) => {
                fence.finish();
                Ok(reply)
            }
            Err(error) => {
                self.rejected(&error, fence);
                Err(error)
            }
        }
    }

    /// Run one statement of a reviewed file and drop the rows it returns,
    /// whatever their number and types.
    pub(crate) async fn run(&mut self, sql: &str, deadline: Instant) -> Result<(), DriverFailure> {
        self.each(sql, |_| true, |_| Ok(()), deadline).await?;
        Ok(())
    }

    /// What one query of an operator returns. It does not run when its result
    /// cannot be one boolean.
    pub(crate) async fn ask(
        &mut self,
        sql: &str,
        deadline: Instant,
    ) -> Result<CheckAnswer, DriverFailure> {
        let boolean = |columns: &[tokio_postgres::Column]| matches!(columns, [column] if *column.type_() == Type::BOOL);
        let (mut rows, mut value) = (0usize, None);
        let read = |row: &tokio_postgres::Row| {
            rows += 1;
            value = row
                .try_get::<_, Option<bool>>(0)
                .map_err(|_| fail(DriverFailureCode::InvalidReply, DriverStage::Executing))?;
            Ok(())
        };
        // A second row already says that the result is not one boolean. A limit in
        // the query, unlike one on the rows to fetch, keeps parallel workers.
        let sql = format!("SELECT * FROM (\n{sql}\n) AS answer LIMIT 2");
        let ran = self.each(&sql, boolean, read, deadline).await?;
        Ok(match (ran, rows, value) {
            (true, 1, Some(true)) => CheckAnswer::True,
            (true, 1, Some(false)) => CheckAnswer::False,
            (true, 1, None) => CheckAnswer::Null,
            _ => CheckAnswer::Shape,
        })
    }

    /// Run one statement when it returns `wanted` columns, and hand over its
    /// rows. Only the session's response limits apply. The extended protocol
    /// refuses text that holds more than one statement.
    async fn each(
        &mut self,
        sql: &str,
        wanted: impl FnOnce(&[tokio_postgres::Column]) -> bool,
        mut read: impl FnMut(&tokio_postgres::Row) -> Result<(), DriverFailure>,
        deadline: Instant,
    ) -> Result<bool, DriverFailure> {
        self.dispatchable()?;
        if sql.len() > self.limits.statement_bytes {
            return Err(fail(
                DriverFailureCode::BudgetExceeded,
                DriverStage::BeforeRequest,
            ));
        }
        let fence = self.fence(deadline)?;
        let transaction = self
            .transaction
            .as_ref()
            .expect("admitted live transaction");
        let result = timeout_at(deadline.into(), async {
            let failed = |error| response_error(&fence.state, error, DriverStage::Executing);
            let statement = transaction.prepare_typed(sql, &[]).await.map_err(failed)?;
            if !statement.params().is_empty() {
                // Nothing fills a `$1`; sent as plain text the server says so.
                return Err(server_error("42P02", DriverStage::Executing));
            }
            if !wanted(statement.columns()) {
                return Ok(false);
            }
            let parameters: [&(dyn ToSql + Sync); 0] = [];
            let stream = transaction
                .query_raw(&statement, parameters)
                .await
                .map_err(failed)?;
            let mut stream = std::pin::pin!(stream);
            while let Some(row) = poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
                read(&row.map_err(failed)?)?;
            }
            Ok(true)
        })
        .await
        .map_err(|_| fail(DriverFailureCode::Deadline, DriverStage::Executing))?;
        match result {
            Ok(ran) => {
                fence.finish();
                Ok(ran)
            }
            Err(error) => {
                self.rejected(&error, fence);
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn query_limits_and_supported_types_are_closed_before_dispatch() {
        for limits in [
            QueryLimits {
                rows: 65537,
                cell_bytes: 1,
                total_bytes: 1,
            },
            QueryLimits {
                rows: 1,
                cell_bytes: 2,
                total_bytes: 1,
            },
            QueryLimits {
                rows: 1,
                cell_bytes: 1,
                total_bytes: 16 * 1024 * 1024 + 1,
            },
        ] {
            assert_eq!(
                limits.validate().unwrap_err().stage,
                DriverStage::BeforeRequest
            );
        }
        assert!(supported(&Type::BYTEA));
        assert!(supported(&Type::INT8));
        assert!(!supported(&Type::JSONB));
        assert!(!supported(&Type::TEXT_ARRAY));
    }
    #[test]
    fn rows_nulls_and_empty_values_consume_bounded_bookkeeping() {
        let mut budget = Budget {
            limits: QueryLimits {
                rows: 1,
                cell_bytes: 4,
                total_bytes: 1024,
            },
            rows: 0,
            bytes: 0,
        };
        budget.row(2).unwrap();
        assert!(budget.bytes > 0);
        assert_eq!(
            budget.row(0).unwrap_err().code,
            DriverFailureCode::BudgetExceeded
        );
        let original = budget.bytes;
        assert!(budget.cell(5).is_err());
        assert_eq!(budget.bytes, original);
        budget.cell(4).unwrap();
        assert_eq!(budget.bytes, original + 4);
        assert!(budget.charge(usize::MAX).is_err());
        assert_eq!(budget.bytes, original + 4);
        budget.limits.total_bytes = budget.bytes;
        assert!(budget.cell(1).is_err());
    }
}
