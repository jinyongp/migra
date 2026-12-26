//! What a transaction did outside the registered schemas.
//!
//! A catalog row a transaction changed has another `xmin`, and the relation
//! locks it took stay until it ends. The first shows definitions, the second
//! shows rows, also when a function or a trigger wrote them. Changes to roles
//! and to the settings of a database keep the lock on their catalog too. A
//! role that may be changed takes the same lock as the settings of a database,
//! so those are compared as definitions.
//!
//! Not seen: a subscription, a user mapping or a grant on another database made
//! inside a function, comments on anything but relations, a sequence moved
//! inside a savepoint that was rolled back, and work done over another
//! connection. A definition another session commits in the meantime looks like a
//! change of this transaction.
use super::*;

/// The definition of a relation. Its row has another `xmin` as well after a
/// session refreshed, truncated or reindexed it, and a transaction that did so
/// itself holds a lock.
const RELATION_DEFINITION: &str = "x.relname, x.relnamespace, x.reloftype, x.relowner, x.relam, \
     x.reltablespace, x.relpersistence, x.relkind, x.relnatts, x.relchecks, x.relrowsecurity, \
     x.relforcerowsecurity, x.relreplident, x.relispartition, x.relacl, x.reloptions, \
     x.relpartbound";
/// Catalogs of the whole server whose changes keep their lock.
const SHARED: &str = "'pg_catalog.pg_database'::pg_catalog.regclass, \
     'pg_catalog.pg_tablespace'::pg_catalog.regclass";
/// Those of them that changing a role writes.
const ROLES: &str = "'pg_catalog.pg_authid'::pg_catalog.regclass, \
     'pg_catalog.pg_auth_members'::pg_catalog.regclass, \
     'pg_catalog.pg_db_role_setting'::pg_catalog.regclass";

/// Schemas a file may change: the registered ones, and the ones the server
/// fills itself.
const INSIDE: &str = "SELECT n.oid FROM pg_catalog.pg_namespace n \
     WHERE n.nspname::pg_catalog.text = ANY($1) \
       OR n.nspname IN ('pg_catalog', 'information_schema', 'pg_toast') \
       OR n.nspname ~ '^pg_(toast_)?temp_[0-9]+$'";

/// Catalog, what identifies a row, and which rows count as outside. A refusal
/// names the first one that changed, so what brings others along comes first.
const ROWS: &[(&str, &str, &str)] = &[
    ("pg_namespace", "x.oid", "x.oid NOT IN (TABLE inside)"),
    // An extension is in a schema, and what it makes without one belongs to it.
    ("pg_extension", "x.oid", "x.oid NOT IN (TABLE extension)"),
    ("pg_class", "x.oid", "x.relnamespace NOT IN (TABLE inside)"),
    (
        "pg_attribute",
        "x.attrelid, x.attnum",
        "x.attrelid IN (TABLE relation)",
    ),
    ("pg_attrdef", "x.oid", "x.adrelid IN (TABLE relation)"),
    (
        "pg_index",
        "x.indexrelid",
        "x.indexrelid IN (TABLE relation)",
    ),
    (
        "pg_inherits",
        "x.inhrelid, x.inhseqno",
        "x.inhrelid IN (TABLE relation)",
    ),
    (
        "pg_partitioned_table",
        "x.partrelid",
        "x.partrelid IN (TABLE relation)",
    ),
    (
        "pg_sequence",
        "x.seqrelid",
        "x.seqrelid IN (TABLE relation)",
    ),
    (
        "pg_foreign_table",
        "x.ftrelid",
        "x.ftrelid IN (TABLE relation)",
    ),
    ("pg_trigger", "x.oid", "x.tgrelid IN (TABLE relation)"),
    ("pg_rewrite", "x.oid", "x.ev_class IN (TABLE relation)"),
    ("pg_policy", "x.oid", "x.polrelid IN (TABLE relation)"),
    (
        "pg_publication_rel",
        "x.oid",
        "x.prrelid IN (TABLE relation)",
    ),
    (
        "pg_constraint",
        "x.oid",
        "CASE WHEN x.conrelid <> 0 THEN x.conrelid IN (TABLE relation) \
         WHEN x.contypid <> 0 THEN x.contypid IN (TABLE type) \
         ELSE x.connamespace NOT IN (TABLE inside) END",
    ),
    ("pg_type", "x.oid", "x.oid IN (TABLE type)"),
    ("pg_enum", "x.oid", "x.enumtypid IN (TABLE type)"),
    ("pg_range", "x.rngtypid", "x.rngtypid IN (TABLE type)"),
    ("pg_proc", "x.oid", "x.oid IN (TABLE routine)"),
    (
        "pg_aggregate",
        "x.aggfnoid::pg_catalog.oid",
        "x.aggfnoid::pg_catalog.oid IN (TABLE routine)",
    ),
    (
        "pg_operator",
        "x.oid",
        "x.oprnamespace NOT IN (TABLE inside)",
    ),
    (
        "pg_opclass",
        "x.oid",
        "x.opcnamespace NOT IN (TABLE inside)",
    ),
    ("pg_opfamily", "x.oid", "x.oid IN (TABLE family)"),
    ("pg_amop", "x.oid", "x.amopfamily IN (TABLE family)"),
    ("pg_amproc", "x.oid", "x.amprocfamily IN (TABLE family)"),
    (
        "pg_collation",
        "x.oid",
        "x.collnamespace NOT IN (TABLE inside)",
    ),
    (
        "pg_conversion",
        "x.oid",
        "x.connamespace NOT IN (TABLE inside)",
    ),
    ("pg_ts_config", "x.oid", "x.oid IN (TABLE configuration)"),
    (
        "pg_ts_config_map",
        "x.mapcfg, x.maptokentype, x.mapseqno",
        "x.mapcfg IN (TABLE configuration)",
    ),
    (
        "pg_ts_dict",
        "x.oid",
        "x.dictnamespace NOT IN (TABLE inside)",
    ),
    (
        "pg_ts_parser",
        "x.oid",
        "x.prsnamespace NOT IN (TABLE inside)",
    ),
    (
        "pg_ts_template",
        "x.oid",
        "x.tmplnamespace NOT IN (TABLE inside)",
    ),
    (
        "pg_statistic_ext",
        "x.oid",
        "x.stxnamespace NOT IN (TABLE inside)",
    ),
    // The catalog of the registered schemas has those of the whole database, so
    // a file may change them and the next one starts from what it left.
    (
        "pg_default_acl",
        "x.oid",
        "x.defaclnamespace <> 0 AND x.defaclnamespace NOT IN (TABLE inside)",
    ),
    // These belong to no schema.
    (
        "pg_database",
        "x.oid",
        "x.datname = pg_catalog.current_database()",
    ),
    // The settings of no role in particular.
    (
        "pg_db_role_setting",
        "x.setdatabase",
        "x.setrole = 0 AND x.setdatabase IN (0, (SELECT d.oid \
           FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database()))",
    ),
    ("pg_tablespace", "x.oid", "true"),
    ("pg_parameter_acl", "x.oid", "true"),
    ("pg_cast", "x.oid", UNOWNED),
    ("pg_transform", "x.oid", UNOWNED),
    ("pg_language", "x.oid", UNOWNED),
    ("pg_am", "x.oid", UNOWNED),
    ("pg_event_trigger", "x.oid", UNOWNED),
    ("pg_publication", "x.oid", "true"),
    ("pg_publication_namespace", "x.oid", "true"),
    ("pg_foreign_data_wrapper", "x.oid", UNOWNED),
    ("pg_foreign_server", "x.oid", UNOWNED),
    ("pg_largeobject_metadata", "x.oid", "true"),
];

/// Not made by an extension of a registered schema.
const UNOWNED: &str = "(x.tableoid, x.oid) NOT IN (SELECT d.classid, d.objid \
     FROM pg_catalog.pg_depend d \
     WHERE d.refclassid = 'pg_catalog.pg_extension'::pg_catalog.regclass \
       AND d.refobjid IN (TABLE extension) AND d.deptype = 'e')";
/// The extensions of the registered schemas, which their catalog lists.
const EXTENSION: &str = "SELECT x.oid FROM pg_catalog.pg_extension x \
     JOIN pg_catalog.pg_namespace n ON n.oid = x.extnamespace \
     WHERE n.nspname::pg_catalog.text = ANY($1)";

fn fingerprint_sql() -> String {
    let members = [
        ("relation", "pg_class", "relnamespace"),
        ("type", "pg_type", "typnamespace"),
        ("routine", "pg_proc", "pronamespace"),
        ("family", "pg_opfamily", "opfnamespace"),
        ("configuration", "pg_ts_config", "cfgnamespace"),
    ]
    .map(|(name, catalog, namespace)| {
        format!(
            "{name} AS MATERIALIZED (SELECT x.oid FROM pg_catalog.{catalog} x \
             WHERE x.{namespace} NOT IN (TABLE inside))"
        )
    });
    let rows: Vec<_> = ROWS
        .iter()
        .map(|(catalog, identity, outside)| {
            let version = match *catalog {
                "pg_class" => RELATION_DEFINITION,
                _ => "x.xmin",
            };
            format!(
                "SELECT '{catalog}', pg_catalog.concat_ws(' ', {identity}, {version}) \
                 FROM pg_catalog.{catalog} x WHERE {outside}"
            )
        })
        .collect();
    format!(
        "WITH inside AS MATERIALIZED ({INSIDE}), \
         extension AS MATERIALIZED ({EXTENSION}), {}, seen(catalog, entry) AS ({}), \
         part(catalog, entries) AS (SELECT catalog, pg_catalog.concat_ws(':', \
           pg_catalog.count(*), pg_catalog.sum(pg_catalog.hashtextextended(entry, 0))) \
           FROM seen GROUP BY catalog) \
         SELECT pg_catalog.string_agg(pg_catalog.concat_ws(' ', catalog, entries), ',' \
           ORDER BY catalog) FROM part",
        members.join(", "),
        rows.join(" UNION ALL ")
    )
}

/// The first catalog of [`ROWS`] with a definition that changed between two
/// values of [`fingerprint`].
pub(super) fn changed(before: &str, now: &str) -> Option<&'static str> {
    let part = |value: &str, catalog: &str| {
        (value.split(','))
            .find_map(|part| part.strip_prefix(catalog)?.strip_prefix(' '))
            .map(str::to_owned)
    };
    (ROWS.iter().map(|(catalog, ..)| *catalog))
        .find(|catalog| part(before, catalog) != part(now, catalog))
}

/// Two equal values mean no definition outside `schemas` changed between them.
pub(super) async fn fingerprint(
    transaction: &mut PgTransaction<'_>,
    schemas: &[String],
    deadline: Instant,
) -> Result<String, DriverFailure> {
    let statement = transaction
        .prepare(&fingerprint_sql(), &[Type::TEXT_ARRAY], deadline)
        .await?;
    let reply = transaction
        .query(&statement, &[&schemas], READ_LIMITS, deadline)
        .await?;
    match reply.into_rows().pop().map(|mut row| row.pop()) {
        Some(Some(QueryValue::Text(value))) => Ok(value),
        _ => Err(invalid()),
    }
}

/// `$2` may be written, `$3` are the tables only Migra may write, `$4` are the
/// ones of them this transaction holds in SHARE ROW EXCLUSIVE mode itself, and
/// `$5` still have the lock of a row Migra wrote. `roles` may be changed.
fn written_sql(roles: bool) -> String {
    let shared = if roles {
        SHARED.to_owned()
    } else {
        format!("{SHARED}, {ROLES}")
    };
    format!(
        "WITH inside AS MATERIALIZED ({INSIDE}) \
         SELECT pg_catalog.array_position($3, l.relation), \
           CASE WHEN l.relation <> ALL($3) \
             THEN pg_catalog.format('%I.%I', n.nspname, c.relname) ELSE '' END \
         FROM pg_catalog.pg_locks l \
         LEFT JOIN pg_catalog.pg_class c ON c.oid = l.relation \
         LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE l.locktype = 'relation' AND l.pid = pg_catalog.pg_backend_pid() \
           AND l.mode NOT IN ('AccessShareLock', 'RowShareLock') \
           AND CASE WHEN l.database = 0 THEN l.relation IN ({shared}) \
             ELSE l.database = (SELECT d.oid FROM pg_catalog.pg_database d \
                 WHERE d.datname = pg_catalog.current_database()) \
               AND l.relation <> ALL($2) \
               AND NOT (l.relation = ANY($5) AND l.mode = 'RowExclusiveLock') \
               AND CASE WHEN l.relation = ANY($3) \
                 THEN l.relation <> ALL($4) OR l.mode <> 'ShareRowExclusiveLock' \
                 ELSE c.relkind IN ('r', 'p', 'm', 'S', 'f', 'v') \
                   AND c.relnamespace NOT IN (TABLE inside) END END \
         ORDER BY 1 NULLS LAST, 2 LIMIT 1"
    )
}

pub(super) enum Written {
    /// One of the `tables`.
    History(String),
    Outside(String),
}

pub(super) struct Histories<'a> {
    /// Relations the record of a file may write.
    pub writable: &'a [u32],
    /// Those the record of an earlier file has written.
    pub inserted: &'a [u32],
    /// Every adopted history table and version table with its name. One that
    /// is gone by now has none in the catalog.
    pub tables: &'a [(u32, String)],
    /// Those Migra holds itself.
    pub locked: &'a [u32],
}

/// The first relation this transaction may have written and should not have.
pub(super) async fn written(
    transaction: &mut PgTransaction<'_>,
    schemas: &[String],
    roles: bool,
    histories: Histories<'_>,
    deadline: Instant,
) -> Result<Option<Written>, DriverFailure> {
    let tables: Vec<_> = histories.tables.iter().map(|(oid, _)| *oid).collect();
    let statement = transaction
        .prepare(
            &written_sql(roles),
            &[
                Type::TEXT_ARRAY,
                Type::OID_ARRAY,
                Type::OID_ARRAY,
                Type::OID_ARRAY,
                Type::OID_ARRAY,
            ],
            deadline,
        )
        .await?;
    let reply = transaction
        .query(
            &statement,
            &[
                &schemas,
                &histories.writable,
                &tables,
                &histories.locked,
                &histories.inserted,
            ],
            READ_LIMITS,
            deadline,
        )
        .await?;
    match reply.into_rows().pop().map(<[_; 2]>::try_from) {
        None => Ok(None),
        Some(Ok([QueryValue::Null, QueryValue::Text(name)])) => Ok(Some(Written::Outside(name))),
        Some(Ok([QueryValue::Int32(at), _])) => {
            let table = usize::try_from(at - 1).ok();
            let (_, name) = (table.and_then(|at| histories.tables.get(at))).ok_or_else(invalid)?;
            Ok(Some(Written::History(name.clone())))
        }
        _ => Err(invalid()),
    }
}
