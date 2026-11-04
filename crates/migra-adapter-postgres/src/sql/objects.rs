use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Deferral {
    Immediate,
    DeferrableImmediate,
    DeferrableDeferred,
}
impl Deferral {
    fn sql(self) -> &'static str {
        match self {
            Self::Immediate => " NOT DEFERRABLE",
            Self::DeferrableImmediate => " DEFERRABLE INITIALLY IMMEDIATE",
            Self::DeferrableDeferred => " DEFERRABLE INITIALLY DEFERRED",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ReferenceAction {
    NoAction,
    Restrict,
    Cascade,
    SetNull,
    SetDefault,
}
impl ReferenceAction {
    fn sql(self) -> &'static str {
        match self {
            Self::NoAction => "NO ACTION",
            Self::Restrict => "RESTRICT",
            Self::Cascade => "CASCADE",
            Self::SetNull => "SET NULL",
            Self::SetDefault => "SET DEFAULT",
        }
    }
}
#[derive(Clone, Eq, PartialEq)]
pub enum ConstraintDefinition {
    PrimaryKey {
        columns: Vec<Identifier>,
        deferral: Deferral,
    },
    Unique {
        columns: Vec<Identifier>,
        nulls_not_distinct: bool,
        deferral: Deferral,
    },
    ForeignKey {
        columns: Vec<Identifier>,
        referenced_table: QualifiedName,
        referenced_columns: Vec<Identifier>,
        on_update: ReferenceAction,
        on_delete: ReferenceAction,
        deferral: Deferral,
        not_valid: bool,
    },
}
#[derive(Clone, Eq, PartialEq)]
pub enum ConstraintCommand {
    Add {
        table: QualifiedName,
        name: Identifier,
        definition: ConstraintDefinition,
    },
    Validate {
        table: QualifiedName,
        name: Identifier,
    },
    Drop {
        table: QualifiedName,
        name: Identifier,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum SortDirection {
    Ascending,
    Descending,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum NullPosition {
    First,
    Last,
}
#[derive(Clone, Eq, PartialEq)]
pub struct IndexKey {
    pub column: Identifier,
    pub direction: SortDirection,
    pub nulls: NullPosition,
}
#[derive(Clone, Eq, PartialEq)]
pub struct CreateBtree {
    pub table: QualifiedName,
    /// PostgreSQL creates the index in its table's schema; no other namespace.
    pub name: Identifier,
    pub keys: Vec<IndexKey>,
    pub include: Vec<Identifier>,
    pub unique: bool,
    pub nulls_not_distinct: bool,
    pub concurrently: bool,
}
#[derive(Clone, Eq, PartialEq)]
pub enum BtreeCommand {
    Create(CreateBtree),
    Drop {
        index: QualifiedName,
        concurrently: bool,
    },
    Reindex {
        index: QualifiedName,
        concurrently: bool,
    },
}
impl BtreeCommand {
    pub(super) fn concurrently(&self) -> bool {
        match self {
            Self::Create(value) => value.concurrently,
            Self::Drop { concurrently, .. } | Self::Reindex { concurrently, .. } => *concurrently,
        }
    }
}
fn keys<'a>(
    names: impl IntoIterator<Item = &'a Identifier>,
    count: usize,
    limits: SqlBuildLimits,
    allow_empty: bool,
) -> Result<(), SqlBuildFailure> {
    if count == 0 && !allow_empty {
        return Err(failure(SqlBuildViolation::EmptyKeys, Some(0), None));
    }
    let limit = limits.columns.min(32);
    if count > limit {
        return Err(failure(
            SqlBuildViolation::KeyBudget,
            Some(count),
            Some(limit),
        ));
    }
    let mut seen = BTreeSet::new();
    if names.into_iter().any(|name| !seen.insert(name)) {
        return Err(failure(SqlBuildViolation::DuplicateKey, None, None));
    }
    Ok(())
}
fn names(sql: &mut String, columns: &[Identifier], limit: usize) -> Result<(), SqlBuildFailure> {
    append(sql, " (", limit)?;
    for (index, name) in columns.iter().enumerate() {
        if index != 0 {
            append(sql, ", ", limit)?;
        }
        append(sql, &name.quoted(), limit)?;
    }
    append(sql, ")", limit)
}
pub(super) fn constraint(
    sql: &mut String,
    command: &ConstraintCommand,
    limits: SqlBuildLimits,
) -> Result<(), SqlBuildFailure> {
    let limit = limits.statement_bytes;
    let table = match command {
        ConstraintCommand::Add { table, .. }
        | ConstraintCommand::Validate { table, .. }
        | ConstraintCommand::Drop { table, .. } => table,
    };
    append(sql, "ALTER TABLE ", limit)?;
    append(sql, &table.quoted(), limit)?;
    match command {
        ConstraintCommand::Validate { name, .. } => {
            append(sql, " VALIDATE CONSTRAINT ", limit)?;
            append(sql, &name.quoted(), limit)?;
        }
        ConstraintCommand::Drop { name, .. } => {
            append(sql, " DROP CONSTRAINT ", limit)?;
            append(sql, &name.quoted(), limit)?;
            append(sql, " RESTRICT", limit)?;
        }
        ConstraintCommand::Add {
            name, definition, ..
        } => {
            append(sql, " ADD CONSTRAINT ", limit)?;
            append(sql, &name.quoted(), limit)?;
            match definition {
                ConstraintDefinition::PrimaryKey { columns, deferral } => {
                    keys(columns, columns.len(), limits, false)?;
                    append(sql, " PRIMARY KEY", limit)?;
                    names(sql, columns, limit)?;
                    append(sql, deferral.sql(), limit)?;
                }
                ConstraintDefinition::Unique {
                    columns,
                    nulls_not_distinct,
                    deferral,
                } => {
                    keys(columns, columns.len(), limits, false)?;
                    append(
                        sql,
                        if *nulls_not_distinct {
                            " UNIQUE NULLS NOT DISTINCT"
                        } else {
                            " UNIQUE"
                        },
                        limit,
                    )?;
                    names(sql, columns, limit)?;
                    append(sql, deferral.sql(), limit)?;
                }
                ConstraintDefinition::ForeignKey {
                    columns,
                    referenced_table,
                    referenced_columns,
                    on_update,
                    on_delete,
                    deferral,
                    not_valid,
                } => {
                    keys(columns, columns.len(), limits, false)?;
                    keys(referenced_columns, referenced_columns.len(), limits, false)?;
                    if columns.len() != referenced_columns.len() {
                        return Err(failure(
                            SqlBuildViolation::ForeignKeyArity,
                            Some(referenced_columns.len()),
                            Some(columns.len()),
                        ));
                    }
                    append(sql, " FOREIGN KEY", limit)?;
                    names(sql, columns, limit)?;
                    append(sql, " REFERENCES ", limit)?;
                    append(sql, &referenced_table.quoted(), limit)?;
                    names(sql, referenced_columns, limit)?;
                    append(sql, " MATCH SIMPLE ON UPDATE ", limit)?;
                    append(sql, on_update.sql(), limit)?;
                    append(sql, " ON DELETE ", limit)?;
                    append(sql, on_delete.sql(), limit)?;
                    append(sql, deferral.sql(), limit)?;
                    if *not_valid {
                        append(sql, " NOT VALID", limit)?;
                    }
                }
            }
        }
    }
    Ok(())
}
pub(super) fn btree(
    sql: &mut String,
    command: &BtreeCommand,
    limits: SqlBuildLimits,
) -> Result<(), SqlBuildFailure> {
    let limit = limits.statement_bytes;
    match command {
        BtreeCommand::Create(value) => {
            keys(
                value.keys.iter().map(|k| &k.column).chain(&value.include),
                value.keys.len().saturating_add(value.include.len()),
                limits,
                false,
            )?;
            if value.keys.is_empty() {
                return Err(failure(SqlBuildViolation::EmptyKeys, Some(0), None));
            }
            if value.nulls_not_distinct && !value.unique {
                return Err(failure(SqlBuildViolation::InvalidIndexOptions, None, None));
            }
            append(
                sql,
                if value.unique {
                    "CREATE UNIQUE INDEX "
                } else {
                    "CREATE INDEX "
                },
                limit,
            )?;
            if value.concurrently {
                append(sql, "CONCURRENTLY ", limit)?;
            }
            append(sql, &value.name.quoted(), limit)?;
            append(sql, " ON ", limit)?;
            append(sql, &value.table.quoted(), limit)?;
            append(sql, " USING btree (", limit)?;
            for (index, key) in value.keys.iter().enumerate() {
                if index != 0 {
                    append(sql, ", ", limit)?;
                }
                append(sql, &key.column.quoted(), limit)?;
                append(
                    sql,
                    match key.direction {
                        SortDirection::Ascending => " ASC",
                        SortDirection::Descending => " DESC",
                    },
                    limit,
                )?;
                append(
                    sql,
                    match key.nulls {
                        NullPosition::First => " NULLS FIRST",
                        NullPosition::Last => " NULLS LAST",
                    },
                    limit,
                )?;
            }
            append(sql, ")", limit)?;
            if !value.include.is_empty() {
                append(sql, " INCLUDE", limit)?;
                names(sql, &value.include, limit)?;
            }
            if value.nulls_not_distinct {
                append(sql, " NULLS NOT DISTINCT", limit)?;
            }
        }
        BtreeCommand::Drop {
            index,
            concurrently,
        }
        | BtreeCommand::Reindex {
            index,
            concurrently,
        } => {
            append(
                sql,
                if matches!(command, BtreeCommand::Drop { .. }) {
                    "DROP INDEX "
                } else {
                    "REINDEX INDEX "
                },
                limit,
            )?;
            if *concurrently {
                append(sql, "CONCURRENTLY ", limit)?;
            }
            append(sql, &index.quoted(), limit)?;
            if matches!(command, BtreeCommand::Drop { .. }) {
                append(sql, " RESTRICT", limit)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(value: &str) -> Identifier {
        Identifier::new(value.into()).unwrap()
    }
    fn table() -> QualifiedName {
        QualifiedName {
            schema: id("tenant/東京"),
            name: id("orders"),
        }
    }
    fn limits() -> SqlBuildLimits {
        SqlBuildLimits {
            statement_bytes: 8192,
            columns: 1600,
        }
    }
    fn foreign(columns: Vec<Identifier>, referenced_columns: Vec<Identifier>) -> SchemaCommand {
        SchemaCommand::Constraint(ConstraintCommand::Add {
            table: table(),
            name: id("customer\"fk"),
            definition: ConstraintDefinition::ForeignKey {
                columns,
                referenced_table: QualifiedName {
                    schema: id("shared"),
                    name: id("customers"),
                },
                referenced_columns,
                on_update: ReferenceAction::NoAction,
                on_delete: ReferenceAction::Restrict,
                deferral: Deferral::DeferrableDeferred,
                not_valid: true,
            },
        })
    }
    fn index() -> CreateBtree {
        CreateBtree {
            table: table(),
            name: id("orders_ix"),
            keys: vec![IndexKey {
                column: id("customer_id"),
                direction: SortDirection::Descending,
                nulls: NullPosition::Last,
            }],
            include: vec![id("payload")],
            unique: true,
            nulls_not_distinct: true,
            concurrently: true,
        }
    }
    #[test]
    fn foreign_keys_use_quoted_scope_and_explicit_staged_validation() {
        let generated =
            generate(foreign(vec![id("customer_id")], vec![id("id")]), limits()).unwrap();
        assert_eq!(
            generated.sql(),
            "ALTER TABLE \"tenant/東京\".\"orders\" ADD CONSTRAINT \"customer\"\"fk\" FOREIGN KEY (\"customer_id\") REFERENCES \"shared\".\"customers\" (\"id\") MATCH SIMPLE ON UPDATE NO ACTION ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED NOT VALID"
        );
        assert!(!generated.requires_autocommit());
        let validated = generate(
            SchemaCommand::Constraint(ConstraintCommand::Validate {
                table: table(),
                name: id("customer\"fk"),
            }),
            limits(),
        )
        .unwrap();
        assert_eq!(
            validated.sql(),
            "ALTER TABLE \"tenant/東京\".\"orders\" VALIDATE CONSTRAINT \"customer\"\"fk\""
        );
    }
    #[test]
    fn empty_duplicate_over_budget_and_mismatched_foreign_keys_fail_before_dispatch() {
        for (command, expected) in [
            (foreign(vec![], vec![]), SqlBuildViolation::EmptyKeys),
            (
                foreign(vec![id("x"), id("x")], vec![id("a"), id("b")]),
                SqlBuildViolation::DuplicateKey,
            ),
            (
                foreign(vec![id("x")], vec![id("a"), id("b")]),
                SqlBuildViolation::ForeignKeyArity,
            ),
            (
                foreign(
                    (0..33).map(|n| id(&format!("c{n}"))).collect(),
                    vec![id("a")],
                ),
                SqlBuildViolation::KeyBudget,
            ),
        ] {
            assert_eq!(
                generate(command, limits()).err().unwrap().violation,
                expected
            );
        }
    }
    #[test]
    fn concurrent_indexes_have_no_transactional_promotion() {
        let command = generate(
            SchemaCommand::Btree(BtreeCommand::Create(index())),
            limits(),
        )
        .unwrap();
        assert_eq!(
            command.sql(),
            "CREATE UNIQUE INDEX CONCURRENTLY \"orders_ix\" ON \"tenant/東京\".\"orders\" USING btree (\"customer_id\" DESC NULLS LAST) INCLUDE (\"payload\") NULLS NOT DISTINCT"
        );
        assert!(command.requires_autocommit());
        assert_eq!(
            command.require_transactional().unwrap_err().stage,
            DriverStage::BeforeRequest
        );
        let mut regular = index();
        regular.concurrently = false;
        generate(
            SchemaCommand::Btree(BtreeCommand::Create(regular)),
            limits(),
        )
        .unwrap()
        .require_transactional()
        .unwrap();
        for command in [
            BtreeCommand::Drop {
                index: table(),
                concurrently: true,
            },
            BtreeCommand::Reindex {
                index: table(),
                concurrently: true,
            },
        ] {
            assert!(
                generate(SchemaCommand::Btree(command), limits())
                    .unwrap()
                    .requires_autocommit()
            );
        }
    }
    #[test]
    fn covering_columns_cannot_bypass_key_limits_or_duplicate_key_names() {
        let mut value = index();
        value.include = vec![id("customer_id")];
        assert_eq!(
            generate(SchemaCommand::Btree(BtreeCommand::Create(value)), limits())
                .err()
                .unwrap()
                .violation,
            SqlBuildViolation::DuplicateKey
        );
        let mut value = index();
        value.keys.clear();
        assert_eq!(
            generate(SchemaCommand::Btree(BtreeCommand::Create(value)), limits())
                .err()
                .unwrap()
                .violation,
            SqlBuildViolation::EmptyKeys
        );
        let mut value = index();
        value.unique = false;
        assert_eq!(
            generate(SchemaCommand::Btree(BtreeCommand::Create(value)), limits())
                .err()
                .unwrap()
                .violation,
            SqlBuildViolation::InvalidIndexOptions
        );
        let mut value = index();
        value.include = (0..32).map(|n| id(&format!("c{n}"))).collect();
        assert_eq!(
            generate(SchemaCommand::Btree(BtreeCommand::Create(value)), limits())
                .err()
                .unwrap()
                .violation,
            SqlBuildViolation::KeyBudget
        );
    }
    #[test]
    fn unique_primary_and_removal_commands_are_explicit_without_cascade_fallback() {
        for definition in [
            ConstraintDefinition::PrimaryKey {
                columns: vec![id("id")],
                deferral: Deferral::Immediate,
            },
            ConstraintDefinition::Unique {
                columns: vec![id("name")],
                nulls_not_distinct: true,
                deferral: Deferral::DeferrableImmediate,
            },
        ] {
            let generated = generate(
                SchemaCommand::Constraint(ConstraintCommand::Add {
                    table: table(),
                    name: id("key"),
                    definition,
                }),
                limits(),
            )
            .unwrap();
            assert!(!generated.requires_autocommit());
            assert!(!generated.sql().contains("IF NOT EXISTS"));
        }
        assert_eq!(
            generate(
                SchemaCommand::Constraint(ConstraintCommand::Drop {
                    table: table(),
                    name: id("key")
                }),
                limits()
            )
            .unwrap()
            .sql(),
            "ALTER TABLE \"tenant/東京\".\"orders\" DROP CONSTRAINT \"key\" RESTRICT"
        );
    }
}
