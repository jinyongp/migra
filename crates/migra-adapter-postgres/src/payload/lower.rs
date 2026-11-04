use super::*;
type Result<T> = std::result::Result<T, sql::SqlBuildFailure>;
fn id(value: RawIdentifier) -> Result<sql::Identifier> {
    sql::Identifier::new(value.0)
}
fn table(value: QualifiedIdentifier) -> Result<sql::QualifiedName> {
    Ok(sql::QualifiedName {
        schema: id(value.schema)?,
        name: id(value.name)?,
    })
}
fn ids(values: Vec<RawIdentifier>) -> Result<Vec<sql::Identifier>> {
    values.into_iter().map(id).collect()
}
fn index(value: IndexDefinition, concurrently: bool) -> Result<sql::SchemaCommand> {
    Ok(sql::SchemaCommand::Btree(sql::BtreeCommand::Create(
        sql::CreateBtree {
            table: table(value.table)?,
            name: id(value.name)?,
            keys: value
                .keys
                .into_iter()
                .map(|k| {
                    Ok(sql::IndexKey {
                        column: id(k.column)?,
                        direction: k.direction,
                        nulls: k.nulls,
                    })
                })
                .collect::<Result<_>>()?,
            include: ids(value.include)?,
            unique: value.unique,
            nulls_not_distinct: value.nulls_not_distinct,
            concurrently,
        },
    )))
}
fn constraint(value: ConstraintDefinition) -> Result<sql::ConstraintDefinition> {
    Ok(match value {
        ConstraintDefinition::PrimaryKey { columns, deferral } => {
            sql::ConstraintDefinition::PrimaryKey {
                columns: ids(columns)?,
                deferral,
            }
        }
        ConstraintDefinition::Unique {
            columns,
            nulls_not_distinct,
            deferral,
        } => sql::ConstraintDefinition::Unique {
            columns: ids(columns)?,
            nulls_not_distinct,
            deferral,
        },
        ConstraintDefinition::ForeignKey {
            columns,
            referenced_table,
            referenced_columns,
            on_update,
            on_delete,
            deferral,
            not_valid,
        } => sql::ConstraintDefinition::ForeignKey {
            columns: ids(columns)?,
            referenced_table: table(referenced_table)?,
            referenced_columns: ids(referenced_columns)?,
            on_update,
            on_delete,
            deferral,
            not_valid,
        },
    })
}
pub(super) fn transactional(value: TransactionalPayload) -> Result<sql::SchemaCommand> {
    Ok(match value {
        TransactionalPayload::CreateSchema { name } => {
            sql::SchemaCommand::CreateSchema { name: id(name)? }
        }
        TransactionalPayload::CreateTable {
            table: name,
            columns,
        } => sql::SchemaCommand::CreateTable(sql::CreateTable {
            table: table(name)?,
            columns: columns
                .into_iter()
                .map(|c| {
                    Ok(sql::Column {
                        name: id(c.name)?,
                        scalar: c.scalar,
                        nullable: c.nullable,
                    })
                })
                .collect::<Result<_>>()?,
        }),
        TransactionalPayload::AddNullableColumn {
            table: name,
            name: column,
            scalar,
        } => sql::SchemaCommand::AddNullableColumn(sql::AddColumn {
            table: table(name)?,
            column: sql::Column {
                name: id(column)?,
                scalar,
                nullable: true,
            },
        }),
        TransactionalPayload::AddConstraint {
            table: name,
            name: constraint_name,
            definition,
        } => sql::SchemaCommand::Constraint(sql::ConstraintCommand::Add {
            table: table(name)?,
            name: id(constraint_name)?,
            definition: constraint(definition)?,
        }),
        TransactionalPayload::ValidateConstraint {
            table: name,
            name: constraint_name,
        } => sql::SchemaCommand::Constraint(sql::ConstraintCommand::Validate {
            table: table(name)?,
            name: id(constraint_name)?,
        }),
        TransactionalPayload::DropConstraint {
            table: name,
            name: constraint_name,
        } => sql::SchemaCommand::Constraint(sql::ConstraintCommand::Drop {
            table: table(name)?,
            name: id(constraint_name)?,
        }),
        TransactionalPayload::CreateIndex { index: value } => return index(value, false),
        TransactionalPayload::DropIndex { index } => {
            sql::SchemaCommand::Btree(sql::BtreeCommand::Drop {
                index: table(index)?,
                concurrently: false,
            })
        }
        TransactionalPayload::Reindex { index } => {
            sql::SchemaCommand::Btree(sql::BtreeCommand::Reindex {
                index: table(index)?,
                concurrently: false,
            })
        }
    })
}
pub(super) fn concurrent(value: ConcurrentPayload) -> Result<sql::SchemaCommand> {
    Ok(match value {
        ConcurrentPayload::CreateIndex { index: value } => return index(value, true),
        ConcurrentPayload::DropIndex { index } => {
            sql::SchemaCommand::Btree(sql::BtreeCommand::Drop {
                index: table(index)?,
                concurrently: true,
            })
        }
        ConcurrentPayload::Reindex { index } => {
            sql::SchemaCommand::Btree(sql::BtreeCommand::Reindex {
                index: table(index)?,
                concurrently: true,
            })
        }
    })
}
