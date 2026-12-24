//! Business schema evidence read from `pg_catalog` for adoption.
//!
//! The snapshot lists every object of the registered schemas by kind and
//! logical name, with its owner and the privileges granted on it. Business rows
//! and sequence counters are never read. Objects outside the scope appear only
//! as dependency targets, and objects this profile cannot represent are
//! returned in `unsupported` so planning can report them instead of adopting a
//! partial schema.
use crate::driver::*;
use serde_json::{Map, Value, json};
use std::time::Instant;
use tokio_postgres::types::Type;

/// Revision of the snapshot shape; plans pin it with the evidence. Revision 1
/// had no owners and privileges.
pub const CATALOG_FORMAT: u32 = 2;

fn member(catalog: &str, oid: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend x WHERE x.classid = \
         'pg_catalog.{catalog}'::pg_catalog.regclass AND x.objid = {oid} AND x.deptype = 'e')"
    )
}

const IN_SCOPE: &str = "n.nspname::pg_catalog.text = ANY($1::pg_catalog.text[])";

/// Privileges of an access list by grantee. Who granted them is left out.
fn grants(acl: &str) -> String {
    format!(
        "COALESCE((SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(\
             'grantee', g.grantee, 'privileges', g.privileges, 'grantable', g.grantable) \
             ORDER BY g.grantee COLLATE pg_catalog.\"C\") \
           FROM (SELECT CASE WHEN e.grantee = 0 THEN 'public' \
               ELSE pg_catalog.pg_get_userbyid(e.grantee)::pg_catalog.text END AS grantee, \
               pg_catalog.jsonb_agg(DISTINCT e.privilege_type) AS privileges, \
               pg_catalog.jsonb_agg(DISTINCT e.privilege_type) FILTER (WHERE e.is_grantable) AS grantable \
             FROM pg_catalog.aclexplode({acl}) e GROUP BY e.grantee) g), '[]'::pg_catalog.jsonb)"
    )
}

/// The owner, and the privileges unless they are what this kind of object has
/// before any `GRANT` or `REVOKE`.
fn access(kind: char, owner: &str, acl: &str) -> String {
    let default = format!("pg_catalog.acldefault('{kind}', {owner})");
    format!(
        "'owner', pg_catalog.pg_get_userbyid({owner})::pg_catalog.text, 'privileges', NULLIF({}, {})",
        grants(&format!("COALESCE({acl}, {default})")),
        grants(&default)
    )
}

/// `access` of a table or view, with the privileges granted on its columns.
fn relation_access() -> String {
    format!(
        "{}, 'column_privileges', (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(\
             'column', a.attname::pg_catalog.text, 'privileges', {}) ORDER BY a.attnum) \
           FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND NOT a.attisdropped \
             AND pg_catalog.cardinality(a.attacl) > 0)",
        access('r', "c.relowner", "c.relacl"),
        grants("a.attacl")
    )
}

fn namespaces() -> String {
    format!(
        "SELECT 'schema', n.nspname::pg_catalog.text, n.nspname::pg_catalog.text, \
         pg_catalog.jsonb_build_object({})::pg_catalog.text \
         FROM pg_catalog.pg_namespace n WHERE {IN_SCOPE}",
        access('n', "n.nspowner", "n.nspacl")
    )
}

/// `ALTER DEFAULT PRIVILEGES` of the registered schemas, and of the whole
/// database with an empty schema name, because both decide the privileges of
/// objects created here later.
fn default_privileges() -> String {
    format!(
        "SELECT 'default_privileges', COALESCE(n.nspname::pg_catalog.text, ''), \
         pg_catalog.pg_get_userbyid(d.defaclrole)::pg_catalog.text || '.' || \
           CASE d.defaclobjtype WHEN 'r' THEN 'tables' WHEN 'S' THEN 'sequences' \
             WHEN 'f' THEN 'functions' WHEN 'T' THEN 'types' WHEN 'n' THEN 'schemas' \
             ELSE d.defaclobjtype::pg_catalog.text END, \
         pg_catalog.jsonb_build_object('privileges', {})::pg_catalog.text \
         FROM pg_catalog.pg_default_acl d \
         LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace \
         WHERE d.defaclnamespace = 0 OR {IN_SCOPE}",
        grants("d.defaclacl")
    )
}

fn tables() -> String {
    format!(
        "SELECT 'table', n.nspname::pg_catalog.text, c.relname::pg_catalog.text, \
         pg_catalog.jsonb_build_object(\
           'kind', c.relkind::pg_catalog.text, 'persistence', c.relpersistence::pg_catalog.text, \
           'access_method', am.amname::pg_catalog.text, 'options', c.reloptions, \
           'row_security', c.relrowsecurity, 'force_row_security', c.relforcerowsecurity, \
           'replica_identity', c.relreplident::pg_catalog.text, \
           'partition_key', CASE WHEN c.relkind = 'p' THEN pg_catalog.pg_get_partkeydef(c.oid) END, \
           'partition_bound', CASE WHEN c.relispartition \
             THEN pg_catalog.pg_get_expr(c.relpartbound, c.oid) END, \
           'inherits', (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(\
               pn.nspname::pg_catalog.text, pc.relname::pg_catalog.text) ORDER BY i.inhseqno) \
             FROM pg_catalog.pg_inherits i JOIN pg_catalog.pg_class pc ON pc.oid = i.inhparent \
             JOIN pg_catalog.pg_namespace pn ON pn.oid = pc.relnamespace WHERE i.inhrelid = c.oid), \
           'columns', (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(\
               'name', a.attname::pg_catalog.text, \
               'type', pg_catalog.format_type(a.atttypid, a.atttypmod), \
               'not_null', a.attnotnull, \
               'default', pg_catalog.pg_get_expr(d.adbin, d.adrelid), \
               'identity', a.attidentity::pg_catalog.text, \
               'generated', a.attgenerated::pg_catalog.text, \
               'collation', CASE WHEN a.attcollation <> t.typcollation \
                 THEN a.attcollation::pg_catalog.regcollation::pg_catalog.text END) ORDER BY a.attnum) \
             FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type t ON t.oid = a.atttypid \
             LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
             WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped), {}\
         )::pg_catalog.text \
         FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN pg_catalog.pg_am am ON am.oid = c.relam \
         WHERE {IN_SCOPE} AND c.relkind IN ('r', 'p') AND {}",
        relation_access(),
        member("pg_class", "c.oid")
    )
}

/// PostgreSQL 18 also stores column NOT NULL as `contype = 'n'`; 17 does not.
/// Both are represented only by the column's `not_null`.
fn constraints() -> String {
    format!(
        "SELECT 'constraint', n.nspname::pg_catalog.text, \
         c.relname::pg_catalog.text || '.' || k.conname::pg_catalog.text, \
         pg_catalog.jsonb_build_object('table', c.relname::pg_catalog.text, \
           'type', k.contype::pg_catalog.text, \
           'definition', pg_catalog.pg_get_constraintdef(k.oid, true), \
           'validated', k.convalidated)::pg_catalog.text \
         FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid = k.conrelid \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE {IN_SCOPE} AND k.contype <> 'n' AND {}",
        member("pg_class", "c.oid")
    )
}

fn indexes() -> String {
    format!(
        "SELECT 'index', n.nspname::pg_catalog.text, i.relname::pg_catalog.text, \
         pg_catalog.jsonb_build_object('table', c.relname::pg_catalog.text, \
           'definition', pg_catalog.pg_get_indexdef(x.indexrelid), \
           'valid', x.indisvalid, 'replica_identity', x.indisreplident)::pg_catalog.text \
         FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid \
         JOIN pg_catalog.pg_class c ON c.oid = x.indrelid \
         JOIN pg_catalog.pg_namespace n ON n.oid = i.relnamespace \
         WHERE {IN_SCOPE} AND {}",
        member("pg_class", "c.oid")
    )
}

fn views() -> String {
    format!(
        "SELECT CASE c.relkind WHEN 'v' THEN 'view' ELSE 'materialized_view' END, \
         n.nspname::pg_catalog.text, c.relname::pg_catalog.text, \
         pg_catalog.jsonb_build_object('definition', pg_catalog.pg_get_viewdef(c.oid, true), \
           'options', c.reloptions, \
           'columns', (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(\
               'name', a.attname::pg_catalog.text, \
               'type', pg_catalog.format_type(a.atttypid, a.atttypmod)) ORDER BY a.attnum) \
             FROM pg_catalog.pg_attribute a \
             WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped), {})::pg_catalog.text \
         FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE {IN_SCOPE} AND c.relkind IN ('v', 'm') AND {}",
        relation_access(),
        member("pg_class", "c.oid")
    )
}

fn triggers() -> String {
    format!(
        "SELECT 'trigger', n.nspname::pg_catalog.text, \
         c.relname::pg_catalog.text || '.' || t.tgname::pg_catalog.text, \
         pg_catalog.jsonb_build_object('table', c.relname::pg_catalog.text, \
           'definition', pg_catalog.pg_get_triggerdef(t.oid, true), \
           'enabled', t.tgenabled::pg_catalog.text)::pg_catalog.text \
         FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE {IN_SCOPE} AND NOT t.tgisinternal AND {}",
        member("pg_class", "c.oid")
    )
}

fn routines() -> String {
    format!(
        "SELECT CASE p.prokind WHEN 'p' THEN 'procedure' ELSE 'function' END, \
         n.nspname::pg_catalog.text, \
         p.proname::pg_catalog.text || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')', \
         pg_catalog.jsonb_build_object('definition', pg_catalog.pg_get_functiondef(p.oid), {})::pg_catalog.text \
         FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
         WHERE {IN_SCOPE} AND p.prokind IN ('f', 'p', 'w') AND {}",
        access('f', "p.proowner", "p.proacl"),
        member("pg_proc", "p.oid")
    )
}

/// Sequence definitions and ownership only; `last_value` is never read.
fn sequences() -> String {
    format!(
        "SELECT 'sequence', n.nspname::pg_catalog.text, c.relname::pg_catalog.text, \
         pg_catalog.jsonb_build_object('type', pg_catalog.format_type(s.seqtypid, NULL), \
           'start', s.seqstart::pg_catalog.text, 'increment', s.seqincrement::pg_catalog.text, \
           'minimum', s.seqmin::pg_catalog.text, 'maximum', s.seqmax::pg_catalog.text, \
           'cache', s.seqcache::pg_catalog.text, 'cycle', s.seqcycle, \
           'persistence', c.relpersistence::pg_catalog.text, \
           'owned_by', (SELECT pg_catalog.jsonb_build_object('schema', tn.nspname::pg_catalog.text, \
               'table', tc.relname::pg_catalog.text, 'column', ta.attname::pg_catalog.text, \
               'identity', d.deptype = 'i') \
             FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_class tc ON tc.oid = d.refobjid \
             JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace \
             JOIN pg_catalog.pg_attribute ta ON ta.attrelid = d.refobjid AND ta.attnum = d.refobjsubid \
             WHERE d.classid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.objid = c.oid \
               AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass \
               AND d.deptype IN ('a', 'i') LIMIT 1), {})::pg_catalog.text \
         FROM pg_catalog.pg_class c JOIN pg_catalog.pg_sequence s ON s.seqrelid = c.oid \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE {IN_SCOPE} AND {}",
        access('s', "c.relowner", "c.relacl"),
        member("pg_class", "c.oid")
    )
}

fn types() -> String {
    format!(
        "SELECT CASE t.typtype WHEN 'e' THEN 'enum' WHEN 'd' THEN 'domain' \
           WHEN 'r' THEN 'range' ELSE 'composite' END, \
         n.nspname::pg_catalog.text, t.typname::pg_catalog.text, \
         (CASE t.typtype \
           WHEN 'e' THEN pg_catalog.jsonb_build_object('labels', \
             (SELECT pg_catalog.jsonb_agg(e.enumlabel::pg_catalog.text ORDER BY e.enumsortorder) \
              FROM pg_catalog.pg_enum e WHERE e.enumtypid = t.oid)) \
           WHEN 'd' THEN pg_catalog.jsonb_build_object(\
             'base', pg_catalog.format_type(t.typbasetype, t.typtypmod), \
             'not_null', t.typnotnull, 'default', t.typdefault, \
             'collation', CASE WHEN t.typcollation <> 0 \
               THEN t.typcollation::pg_catalog.regcollation::pg_catalog.text END, \
             'constraints', (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(\
                 'name', k.conname::pg_catalog.text, \
                 'definition', pg_catalog.pg_get_constraintdef(k.oid, true)) ORDER BY k.conname) \
               FROM pg_catalog.pg_constraint k WHERE k.contypid = t.oid AND k.contype <> 'n')) \
           WHEN 'r' THEN (SELECT pg_catalog.jsonb_build_object(\
             'subtype', pg_catalog.format_type(r.rngsubtype, NULL), \
             'collation', CASE WHEN r.rngcollation <> 0 \
               THEN r.rngcollation::pg_catalog.regcollation::pg_catalog.text END, \
             'opclass', (SELECT o.opcname::pg_catalog.text FROM pg_catalog.pg_opclass o \
               WHERE o.oid = r.rngsubopc), \
             'canonical', r.rngcanonical::pg_catalog.regproc::pg_catalog.text, \
             'subdiff', r.rngsubdiff::pg_catalog.regproc::pg_catalog.text, \
             'multirange', r.rngmultitypid::pg_catalog.regtype::pg_catalog.text) \
             FROM pg_catalog.pg_range r WHERE r.rngtypid = t.oid) \
           ELSE pg_catalog.jsonb_build_object('attributes', \
             (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(\
                 'name', a.attname::pg_catalog.text, \
                 'type', pg_catalog.format_type(a.atttypid, a.atttypmod)) ORDER BY a.attnum) \
              FROM pg_catalog.pg_attribute a \
              WHERE a.attrelid = t.typrelid AND a.attnum > 0 AND NOT a.attisdropped)) \
         END || pg_catalog.jsonb_build_object({}))::pg_catalog.text \
         FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace \
         WHERE {IN_SCOPE} AND {} AND (t.typtype IN ('e', 'd', 'r') OR (t.typtype = 'c' \
           AND EXISTS (SELECT 1 FROM pg_catalog.pg_class rc \
             WHERE rc.oid = t.typrelid AND rc.relkind = 'c')))",
        access('T', "t.typowner", "t.typacl"),
        member("pg_type", "t.oid")
    )
}

fn policies() -> String {
    format!(
        "SELECT 'policy', n.nspname::pg_catalog.text, \
         c.relname::pg_catalog.text || '.' || p.polname::pg_catalog.text, \
         pg_catalog.jsonb_build_object('table', c.relname::pg_catalog.text, \
           'command', p.polcmd::pg_catalog.text, 'permissive', p.polpermissive, \
           'roles', (SELECT pg_catalog.jsonb_agg(role ORDER BY role) FROM (\
               SELECT CASE WHEN r = 0 THEN 'public' \
                 ELSE pg_catalog.pg_get_userbyid(r)::pg_catalog.text END AS role \
               FROM pg_catalog.unnest(p.polroles) AS r) roles), \
           'using', pg_catalog.pg_get_expr(p.polqual, p.polrelid), \
           'check', pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid))::pg_catalog.text \
         FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid = p.polrelid \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE {IN_SCOPE} AND {}",
        member("pg_class", "c.oid")
    )
}

const EXTENSIONS: &str = "SELECT 'extension', n.nspname::pg_catalog.text, e.extname::pg_catalog.text, \
     pg_catalog.jsonb_build_object('version', e.extversion::pg_catalog.text)::pg_catalog.text \
     FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace \
     WHERE n.nspname::pg_catalog.text = ANY($1::pg_catalog.text[])";

/// Object classes in the registered schemas that this profile cannot adopt.
fn unsupported() -> String {
    let branch =
        |kind: &str, catalog: &str, table: &str, name: &str, namespace: &str, extra: &str| {
            format!(
                "SELECT '{kind}', n.nspname::pg_catalog.text, {name} FROM pg_catalog.{table} o \
             JOIN pg_catalog.pg_namespace n ON n.oid = o.{namespace} \
             WHERE {IN_SCOPE} {extra} AND {}",
                member(catalog, "o.oid")
            )
        };
    [
        branch(
            "aggregate",
            "pg_proc",
            "pg_proc",
            "o.proname::pg_catalog.text || '(' || \
             pg_catalog.pg_get_function_identity_arguments(o.oid) || ')'",
            "pronamespace",
            "AND o.prokind = 'a'",
        ),
        branch(
            "type",
            "pg_type",
            "pg_type",
            "o.typname::pg_catalog.text",
            "typnamespace",
            "AND o.typtype IN ('b', 'p') AND NOT EXISTS \
             (SELECT 1 FROM pg_catalog.pg_type a WHERE a.typarray = o.oid)",
        ),
        branch(
            "foreign_table",
            "pg_class",
            "pg_class",
            "o.relname::pg_catalog.text",
            "relnamespace",
            "AND o.relkind = 'f'",
        ),
        branch(
            "operator",
            "pg_operator",
            "pg_operator",
            "o.oprname::pg_catalog.text",
            "oprnamespace",
            "",
        ),
        branch(
            "operator_class",
            "pg_opclass",
            "pg_opclass",
            "o.opcname::pg_catalog.text",
            "opcnamespace",
            "",
        ),
        branch(
            "operator_family",
            "pg_opfamily",
            "pg_opfamily",
            "o.opfname::pg_catalog.text",
            "opfnamespace",
            "",
        ),
        branch(
            "collation",
            "pg_collation",
            "pg_collation",
            "o.collname::pg_catalog.text",
            "collnamespace",
            "",
        ),
        branch(
            "conversion",
            "pg_conversion",
            "pg_conversion",
            "o.conname::pg_catalog.text",
            "connamespace",
            "",
        ),
        branch(
            "text_search_configuration",
            "pg_ts_config",
            "pg_ts_config",
            "o.cfgname::pg_catalog.text",
            "cfgnamespace",
            "",
        ),
        branch(
            "text_search_dictionary",
            "pg_ts_dict",
            "pg_ts_dict",
            "o.dictname::pg_catalog.text",
            "dictnamespace",
            "",
        ),
        branch(
            "text_search_parser",
            "pg_ts_parser",
            "pg_ts_parser",
            "o.prsname::pg_catalog.text",
            "prsnamespace",
            "",
        ),
        branch(
            "text_search_template",
            "pg_ts_template",
            "pg_ts_template",
            "o.tmplname::pg_catalog.text",
            "tmplnamespace",
            "",
        ),
        branch(
            "statistics",
            "pg_statistic_ext",
            "pg_statistic_ext",
            "o.stxname::pg_catalog.text",
            "stxnamespace",
            "",
        ),
        format!(
            "SELECT 'rule', n.nspname::pg_catalog.text, \
             c.relname::pg_catalog.text || '.' || o.rulename::pg_catalog.text \
             FROM pg_catalog.pg_rewrite o JOIN pg_catalog.pg_class c ON c.oid = o.ev_class \
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
             WHERE {IN_SCOPE} AND o.rulename <> '_RETURN' AND {}",
            member("pg_class", "c.oid")
        ),
    ]
    .join(" UNION ALL ")
}

/// In-scope objects that depend on objects of other user schemas.
const DEPENDENCIES: &str = "SELECT DISTINCT o.type, o.identity, r.type, r.identity \
     FROM pg_catalog.pg_depend d \
     CROSS JOIN LATERAL pg_catalog.pg_identify_object(d.classid, d.objid, d.objsubid) o \
     CROSS JOIN LATERAL pg_catalog.pg_identify_object(d.refclassid, d.refobjid, d.refobjsubid) r \
     WHERE d.deptype IN ('n', 'a') AND o.schema = ANY($1::pg_catalog.text[]) \
       AND r.schema IS NOT NULL AND NOT (r.schema = ANY($1::pg_catalog.text[])) \
       AND r.schema NOT IN ('pg_catalog', 'information_schema')";

const VERSION: &str = "SELECT pg_catalog.current_setting('server_version_num')::pg_catalog.int4";

const ROWS: QueryLimits = QueryLimits {
    rows: 65_536,
    cell_bytes: 1024 * 1024,
    total_bytes: 16 * 1024 * 1024,
};

fn invalid() -> DriverFailure {
    DriverFailure {
        code: DriverFailureCode::InvalidReply,
        stage: DriverStage::Executing,
        sqlstate: None,
    }
}

async fn rows(
    transaction: &mut PgTransaction<'_>,
    sql: &str,
    schemas: &[String],
    deadline: Instant,
) -> Result<Vec<Vec<QueryValue>>, DriverFailure> {
    let statement = transaction
        .prepare(sql, &[Type::TEXT_ARRAY], deadline)
        .await?;
    Ok(transaction
        .query(&statement, &[&schemas], ROWS, deadline)
        .await?
        .into_rows())
}

fn text(value: &QueryValue) -> Result<&str, DriverFailure> {
    match value {
        QueryValue::Text(text) => Ok(text),
        _ => Err(invalid()),
    }
}

/// Read the business schema of `schemas` inside the caller's transaction.
pub(crate) async fn snapshot(
    transaction: &mut PgTransaction<'_>,
    schemas: &[String],
    deadline: Instant,
) -> Result<Value, DriverFailure> {
    let statement = transaction.prepare(VERSION, &[], deadline).await?;
    let reply = transaction
        .query(
            &statement,
            &[],
            QueryLimits {
                rows: 1,
                cell_bytes: 64,
                total_bytes: 256,
            },
            deadline,
        )
        .await?;
    let [row] = reply.rows() else {
        return Err(invalid());
    };
    let [QueryValue::Int32(version)] = row.as_slice() else {
        return Err(invalid());
    };
    let version = u32::try_from(*version).map_err(|_| invalid())?;
    let mut objects = Vec::new();
    let mut unsupported_objects = Vec::new();
    for sql in [
        namespaces(),
        default_privileges(),
        tables(),
        constraints(),
        indexes(),
        views(),
        triggers(),
        routines(),
        sequences(),
        types(),
        policies(),
        EXTENSIONS.to_owned(),
    ] {
        for row in rows(transaction, &sql, schemas, deadline).await? {
            let [kind, schema, name, definition] = row.as_slice() else {
                return Err(invalid());
            };
            let (kind, schema, name) = (text(kind)?, text(schema)?, text(name)?);
            let definition: Map<String, Value> =
                serde_json::from_str(text(definition)?).map_err(|_| invalid())?;
            // A definition function that returns null cannot be compared later.
            if definition.get("definition") == Some(&Value::Null) {
                unsupported_objects.push(json!({"kind":kind,"schema":schema,"name":name,
                    "reason":"unreadable"}));
                continue;
            }
            let mut definition = Value::Object(definition);
            without_nulls(&mut definition);
            objects.push(json!({"kind":kind,"schema":schema,"name":name,"definition":definition}));
        }
    }
    for row in rows(transaction, &unsupported(), schemas, deadline).await? {
        let [kind, schema, name] = row.as_slice() else {
            return Err(invalid());
        };
        unsupported_objects.push(json!({"kind":text(kind)?,"schema":text(schema)?,
            "name":text(name)?,"reason":"unsupported"}));
    }
    let mut dependencies = Vec::new();
    for row in rows(transaction, DEPENDENCIES, schemas, deadline).await? {
        let [kind, identity, target_kind, target] = row.as_slice() else {
            return Err(invalid());
        };
        dependencies.push(json!({"kind":text(kind)?,"identity":text(identity)?,
            "target_kind":text(target_kind)?,"target":text(target)?}));
    }
    Ok(normalize(
        version,
        objects,
        dependencies,
        unsupported_objects,
    ))
}

/// Stored evidence has no JSON null; an absent property means "none".
fn without_nulls(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|_, item| !item.is_null());
            map.values_mut().for_each(without_nulls);
        }
        Value::Array(items) => {
            items.retain(|item| !item.is_null());
            items.iter_mut().for_each(without_nulls);
        }
        _ => {}
    }
}

fn order(value: &Value) -> (String, String, String, String) {
    let field = |key: &str| value[key].as_str().unwrap_or_default().to_owned();
    (
        field("kind"),
        field("schema"),
        field("name"),
        field("identity") + &field("target"),
    )
}

fn normalize(
    version: u32,
    mut objects: Vec<Value>,
    mut dependencies: Vec<Value>,
    mut unsupported: Vec<Value>,
) -> Value {
    for list in [&mut objects, &mut dependencies, &mut unsupported] {
        list.sort_by_key(order);
        list.dedup();
    }
    json!({
        "format_revision": CATALOG_FORMAT,
        "server_version_num": version,
        "server_major": version / 10_000,
        "objects": objects,
        "external_dependencies": dependencies,
        "unsupported": unsupported,
    })
}

/// Remove ledger tables and the objects attached to them. Ledgers are compared
/// by their own definition and rows, so their writes are not schema drift.
pub fn exclude(snapshot: &Value, ledgers: &[(String, String)]) -> Value {
    let mut value = snapshot.clone();
    if ledgers.is_empty() {
        return value;
    }
    let attached = |object: &Value| {
        let schema = object["schema"].as_str().unwrap_or_default();
        let definition = &object["definition"];
        ledgers.iter().any(|(ledger_schema, table)| {
            let owner = &definition["owned_by"];
            (schema == ledger_schema
                && match object["kind"].as_str() {
                    Some("table") => object["name"] == table.as_str(),
                    Some("constraint" | "index" | "trigger" | "policy") => {
                        definition["table"] == table.as_str()
                    }
                    _ => false,
                })
                || (object["kind"] == "sequence"
                    && owner["schema"] == ledger_schema.as_str()
                    && owner["table"] == table.as_str())
        })
    };
    if let Some(objects) = value["objects"].as_array_mut() {
        objects.retain(|object| !attached(object));
    }
    value
}

/// Whether two snapshots have the same business schema. A patch release keeps
/// it; a different major version is drift. Owners and privileges count unless
/// one side was recorded before revision 2 read them.
pub fn same_schema(left: &Value, right: &Value) -> bool {
    let first = [left, right]
        .iter()
        .any(|snapshot| snapshot["format_revision"] == 1);
    comparable(left, first) == comparable(right, first)
}

/// The same for two snapshots exactly when `same_schema` holds between them
/// and both have the present revision.
pub fn digest(
    snapshot: &Value,
) -> Result<migra_contracts::Digest, migra_contracts::codec::JsonBoundaryError> {
    migra_contracts::codec::canonical_json(
        "migra/postgresql-catalog/1",
        &comparable(snapshot, false),
    )
    .map(|document| document.digest)
}

fn comparable(snapshot: &Value, first_revision: bool) -> Value {
    let mut value = snapshot.clone();
    if let Some(object) = value.as_object_mut() {
        object.remove("server_version_num");
    }
    if !first_revision || value["format_revision"] != CATALOG_FORMAT {
        return value;
    }
    value["format_revision"] = json!(1);
    if let Some(objects) = value["objects"].as_array_mut() {
        objects.retain(|object| {
            !matches!(
                object["kind"].as_str(),
                Some("schema" | "default_privileges")
            )
        });
        for object in objects {
            if let Some(definition) = object["definition"].as_object_mut() {
                for key in ["owner", "privileges", "column_privileges"] {
                    definition.remove(key);
                }
            }
        }
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(kind: &str, name: &str) -> Value {
        json!({"kind":kind,"schema":"public","name":name,"definition":{}})
    }

    #[test]
    fn snapshots_sort_by_kind_and_name_and_ignore_patch_releases() {
        let first = normalize(
            170_004,
            vec![
                object("table", "b"),
                object("index", "a"),
                object("table", "a"),
            ],
            vec![],
            vec![],
        );
        let names: Vec<_> = first["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| format!("{}:{}", item["kind"], item["name"]))
            .collect();
        assert_eq!(
            names,
            [r#""index":"a""#, r#""table":"a""#, r#""table":"b""#]
        );
        let patched = normalize(
            170_009,
            vec![
                object("table", "a"),
                object("table", "b"),
                object("index", "a"),
            ],
            vec![],
            vec![],
        );
        assert!(same_schema(&first, &patched));
        let major = normalize(
            180_001,
            vec![
                object("table", "a"),
                object("table", "b"),
                object("index", "a"),
            ],
            vec![],
            vec![],
        );
        assert!(!same_schema(&first, &major));
    }

    #[test]
    fn the_first_revision_is_compared_without_owners_and_privileges() {
        let snapshot = |owner: &str, grantee: &str, column: &str| {
            let mut table = object("table", "a");
            table["definition"] = json!({"columns":[{"name":column}],"owner":owner,
                "privileges":[{"grantee":grantee,"privileges":["SELECT"]}],
                "column_privileges":[]});
            normalize(
                180_000,
                vec![object("schema", "public"), table],
                vec![],
                vec![],
            )
        };
        let first = json!({"format_revision":1,"server_version_num":180_001,"server_major":18,
            "objects":[{"kind":"table","schema":"public","name":"a",
                "definition":{"columns":[{"name":"id"}]}}],
            "external_dependencies":[],"unsupported":[]});
        let current = snapshot("app", "reader", "id");
        assert!(same_schema(&current, &first) && same_schema(&first, &current));
        assert!(!same_schema(&snapshot("app", "reader", "other"), &first));
        // Two current snapshots differ by owner and by privilege.
        assert!(same_schema(&current, &current));
        assert!(!same_schema(&current, &snapshot("other", "reader", "id")));
        assert!(!same_schema(&current, &snapshot("app", "writer", "id")));
        // An unknown revision never equals a known one.
        let mut later = current.clone();
        later["format_revision"] = json!(3);
        assert!(!same_schema(&later, &current) && !same_schema(&later, &first));
    }

    #[test]
    fn stored_definitions_have_no_null() {
        let mut value = json!({"default":null,"columns":[{"collation":null,"name":"a"},null]});
        without_nulls(&mut value);
        assert_eq!(value, json!({"columns":[{"name":"a"}]}));
    }

    #[test]
    fn ledgers_and_their_attached_objects_leave_the_schema_evidence() {
        let attached = |kind: &str, name: &str, definition: Value| json!({"kind":kind,"schema":"public","name":name,"definition":definition});
        let snapshot = normalize(
            170_000,
            vec![
                attached("table", "history", json!({})),
                attached("index", "history_pkey", json!({"table":"history"})),
                attached(
                    "sequence",
                    "history_id_seq",
                    json!({"owned_by":{"schema":"public","table":"history"}}),
                ),
                attached("table", "users", json!({})),
                attached("index", "users_pkey", json!({"table":"users"})),
            ],
            vec![],
            vec![],
        );
        let kept = exclude(&snapshot, &[("public".into(), "history".into())]);
        let names: Vec<_> = kept["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|object| object["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["users_pkey", "users"]);
        assert_eq!(exclude(&snapshot, &[]), snapshot);
    }

    #[test]
    fn catalog_queries_fit_the_driver_statement_budget() {
        for sql in [
            namespaces(),
            default_privileges(),
            tables(),
            constraints(),
            indexes(),
            views(),
            triggers(),
            routines(),
            sequences(),
            types(),
            policies(),
            unsupported(),
        ] {
            assert!(sql.len() < 65_536);
            assert!(sql.contains("$1::pg_catalog.text[]"));
        }
        // Constraints never carry PostgreSQL 18 NOT NULL rows.
        assert!(constraints().contains("k.contype <> 'n'"));
        assert!(types().contains("k.contype <> 'n'"));
    }
}
