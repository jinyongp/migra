use super::*;
use migra_contracts::{
    codec::{self, CodecFailure},
    commands::{CodecErrorCode, CodecLimits},
};

pub const CREATE_ADD_RULE: &str = "bootstrap.create-table-add-nullable-column";

impl PayloadCodec {
    /// The fixed rule proves only the typed shape of the replacement. A caller
    /// must independently prove empty-target isolation and preservation of the
    /// original obligations before choosing the replacement for execution.
    pub fn fold_bootstrap_table(
        &self,
        first: &[u8],
        second: &[u8],
        limits: CodecLimits,
        sql_limits: sql::SqlBuildLimits,
    ) -> Result<Option<serde_json::Value>, PayloadCause> {
        let class = PayloadClass::Transactional;
        let typed = |bytes: &[u8]| -> Result<_, PayloadCause> {
            let statement = self.decode(class, bytes, limits.clone(), sql_limits)?;
            let payload = serde_json::from_slice(bytes)
                .map_err(|_| CodecFailure::from(CodecErrorCode::InvalidType))?;
            Ok((payload, statement))
        };
        let (TransactionalPayload::CreateTable { table, mut columns }, creation) = typed(first)?
        else {
            return Ok(None);
        };
        let (TransactionalPayload::AddNullableColumn { name, scalar, .. }, addition) =
            typed(second)?
        else {
            return Ok(None);
        };
        if sql::atomic_table_creation(&creation, &addition).is_none()
            || columns.len() >= sql_limits.columns
        {
            return Ok(None);
        }
        columns.push(ColumnDefinition {
            name,
            scalar,
            nullable: true,
        });
        let replacement =
            serde_json::to_value(TransactionalPayload::CreateTable { table, columns })
                .map_err(|_| CodecFailure::from(CodecErrorCode::InvalidType))?;
        let bytes = codec::canonical_json("migra/data/1/jcs-rfc8785-v1", &replacement)
            .map_err(CodecFailure::from)?;
        self.decode(class, &bytes.bytes, limits, sql_limits)?;
        Ok(Some(replacement))
    }
}
