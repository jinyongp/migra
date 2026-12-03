//! Provider-owned raw payload grammar. No raw SQL/default/expression fields.
//! These carriers are not validated identifiers or execution permissions.
use crate::sql;
use serde::{Deserialize, Serialize};
mod codec;
mod lower;
pub use codec::{PayloadCause, PayloadClass, PayloadCodec};
mod bootstrap_rewrite;
pub use bootstrap_rewrite::CREATE_ADD_RULE;
#[cfg(test)]
mod tests;

#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RawIdentifier(
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = 63), regex(pattern = r"^[^\u0000]+$"))
    )]
    pub String,
);
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct QualifiedIdentifier {
    pub schema: RawIdentifier,
    pub name: RawIdentifier,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ColumnDefinition {
    pub name: RawIdentifier,
    pub scalar: sql::ScalarType,
    pub nullable: bool,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IndexColumn {
    pub column: RawIdentifier,
    pub direction: sql::SortDirection,
    pub nulls: sql::NullPosition,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IndexDefinition {
    pub table: QualifiedIdentifier,
    pub name: RawIdentifier,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
    pub keys: Vec<IndexColumn>,
    #[cfg_attr(feature = "schema", schemars(length(max = 32)))]
    pub include: Vec<RawIdentifier>,
    pub unique: bool,
    pub nulls_not_distinct: bool,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ConstraintDefinition {
    PrimaryKey {
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
        columns: Vec<RawIdentifier>,
        deferral: sql::Deferral,
    },
    Unique {
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
        columns: Vec<RawIdentifier>,
        nulls_not_distinct: bool,
        deferral: sql::Deferral,
    },
    ForeignKey {
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
        columns: Vec<RawIdentifier>,
        referenced_table: QualifiedIdentifier,
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 32)))]
        referenced_columns: Vec<RawIdentifier>,
        on_update: sql::ReferenceAction,
        on_delete: sql::ReferenceAction,
        deferral: sql::Deferral,
        not_valid: bool,
    },
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TransactionalPayload {
    CreateSchema {
        name: RawIdentifier,
    },
    CreateTable {
        table: QualifiedIdentifier,
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 1600)))]
        columns: Vec<ColumnDefinition>,
    },
    AddNullableColumn {
        table: QualifiedIdentifier,
        name: RawIdentifier,
        scalar: sql::ScalarType,
    },
    AddConstraint {
        table: QualifiedIdentifier,
        name: RawIdentifier,
        definition: ConstraintDefinition,
    },
    ValidateConstraint {
        table: QualifiedIdentifier,
        name: RawIdentifier,
    },
    DropConstraint {
        table: QualifiedIdentifier,
        name: RawIdentifier,
    },
    CreateIndex {
        index: IndexDefinition,
    },
    DropIndex {
        index: QualifiedIdentifier,
    },
    Reindex {
        index: QualifiedIdentifier,
    },
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ConcurrentPayload {
    CreateIndex { index: IndexDefinition },
    DropIndex { index: QualifiedIdentifier },
    Reindex { index: QualifiedIdentifier },
}

/// Development generator: runtime consumes only the committed fixed schema.
#[cfg(feature = "schema")]
pub fn schema_bundle() -> Result<serde_json::Value, &'static str> {
    let mut definitions = serde_json::Map::new();
    for (name, mut schema) in [
        (
            "TransactionalPayload",
            serde_json::to_value(schemars::schema_for!(TransactionalPayload))
                .map_err(|_| "schema projection")?,
        ),
        (
            "ConcurrentPayload",
            serde_json::to_value(schemars::schema_for!(ConcurrentPayload))
                .map_err(|_| "schema projection")?,
        ),
    ] {
        let object = schema.as_object_mut().ok_or("schema object")?;
        object.remove("$schema");
        if let Some(serde_json::Value::Object(children)) = object.remove("$defs") {
            for (key, value) in children {
                if let Some(existing) = definitions.get(&key) {
                    if existing != &value {
                        return Err("conflicting definition");
                    }
                } else {
                    definitions.insert(key, value);
                }
            }
        }
        if definitions.insert(name.into(), schema).is_some() {
            return Err("conflicting root");
        }
    }
    Ok(
        serde_json::json!({"$schema":"https://json-schema.org/draft/2020-12/schema","$defs":definitions}),
    )
}
