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
        let typed = |bytes: &[u8]| -> Result<TransactionalPayload, PayloadCause> {
            self.decode(class, bytes, limits.clone(), sql_limits)?;
            serde_json::from_slice(bytes)
                .map_err(|_| CodecFailure::from(CodecErrorCode::InvalidType).into())
        };
        let TransactionalPayload::CreateTable { table, mut columns } = typed(first)? else {
            return Ok(None);
        };
        let TransactionalPayload::AddNullableColumn {
            table: changed,
            name,
            scalar,
        } = typed(second)?
        else {
            return Ok(None);
        };
        if table.schema.0 != changed.schema.0
            || table.name.0 != changed.name.0
            || columns.len() >= sql_limits.columns.min(1600)
            || columns.iter().any(|column| column.name.0 == name.0)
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
