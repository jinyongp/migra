use crate::{Object, Row, Statement, Witness, evidence};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;

pub const HEAD: &str = "_migra_head";
const CREATE_HEAD: &str = "CREATE TABLE _migra_head (id INTEGER PRIMARY KEY CHECK(id = 1), owner TEXT NOT NULL, bootstrap TEXT NOT NULL, authority INTEGER NOT NULL CHECK(authority > 0), schema_version INTEGER NOT NULL CHECK(schema_version >= 0)) STRICT";
const CREATE_RUN: &str = "CREATE TABLE _migra_run (id TEXT PRIMARY KEY, plan TEXT NOT NULL UNIQUE, admission TEXT NOT NULL, admission_revision INTEGER NOT NULL, reservation_id TEXT UNIQUE, reservation TEXT, reservation_revision INTEGER, result TEXT, result_revision INTEGER, result_schema INTEGER) STRICT";
const CREATE_REQUEST: &str = "CREATE TABLE _migra_request (id TEXT PRIMARY KEY, meaning TEXT NOT NULL, run_id TEXT NOT NULL REFERENCES _migra_run(id)) STRICT";
const CREATE_GUARD: &str =
    "CREATE TABLE _migra_guard (id INTEGER PRIMARY KEY CHECK(id = 1)) STRICT";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revisions {
    pub authority: i64,
    pub schema: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub physical: String,
    pub incarnation: String,
    pub project: String,
    pub scope: String,
    pub graph: String,
}

#[derive(Debug, Deserialize)]
pub struct Head {
    pub owner: String,
    pub bootstrap: String,
    pub authority: String,
    pub schema_version: String,
}

impl Head {
    pub fn revisions(&self) -> Option<Revisions> {
        let authority = self.authority.parse().ok()?;
        let schema = self.schema_version.parse().ok()?;
        (authority > 0 && schema >= 0 && authority > schema)
            .then_some(Revisions { authority, schema })
    }
}

#[derive(Debug, Deserialize)]
pub struct Run {
    pub id: String,
    pub admission: String,
    pub admission_revision: String,
    pub reservation: Option<String>,
    pub reservation_revision: Option<String>,
    pub result: Option<String>,
    pub result_revision: Option<String>,
    pub result_schema: Option<String>,
    pub meaning: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Terminal {
    Committed { receipt: String },
    Rejected { receipt: String },
}

pub enum Lookup<'a> {
    Request(&'a str),
    Plan(&'a str),
    Run(&'a str),
    Reservation(&'a str),
    LatestCommit,
    History {
        after: &'a str,
        limit: NonZeroU32,
        cutoff: i64,
    },
}

pub fn decode<T: serde::de::DeserializeOwned>(rows: Vec<Row>) -> Result<Vec<T>, crate::Failure> {
    rows.into_iter()
        .map(|row| {
            let value = serde_json::to_value(row).map_err(|_| crate::Failure::InvalidResult)?;
            serde_json::from_value(value).map_err(|_| crate::Failure::InvalidResult)
        })
        .collect()
}

pub fn objects() -> Statement {
    Statement::sql(
        "SELECT name, type AS kind, sql AS definition FROM main.sqlite_schema ORDER BY name LIMIT 10001",
    )
}

pub fn user_objects(objects: &[Object], d1: bool) -> impl Iterator<Item = &Object> {
    objects.iter().filter(move |object| {
        !object.name.starts_with("sqlite_")
            && !(d1 && object.name == "_cf_KV")
            && ![
                HEAD,
                "_migra_run",
                "_migra_request",
                "_migra_guard",
                evidence::TABLE,
            ]
            .contains(&object.name.as_str())
    })
}

pub fn has_authority(objects: &[Object]) -> Option<bool> {
    let expected = [
        (HEAD, CREATE_HEAD),
        ("_migra_run", CREATE_RUN),
        ("_migra_request", CREATE_REQUEST),
        ("_migra_guard", CREATE_GUARD),
        // Migra 0.5.0 and older did not make this one.
        (evidence::TABLE, evidence::CREATE),
    ];
    let mut count = 0;
    let mut evidence = 0;
    for (name, definition) in expected {
        if let Some(object) = objects
            .iter()
            .find(|object| object.name.eq_ignore_ascii_case(name))
        {
            if object.name != name
                || object.kind != "table"
                || object.definition.as_deref() != Some(definition)
            {
                return None;
            }
            if name == evidence::TABLE {
                evidence = 1;
            } else {
                count += 1;
            }
        }
    }
    match (count, evidence) {
        (0, 0) => Some(false),
        (4, _) => Some(true),
        _ => None,
    }
}

pub fn head() -> Statement {
    Statement::sql(
        "SELECT owner, bootstrap, CAST(authority AS TEXT) AS authority, CAST(schema_version AS TEXT) AS schema_version FROM _migra_head WHERE id = 1",
    )
}

pub fn lookup(search: Lookup<'_>) -> Statement {
    const COLUMNS: &str = "r.id, r.admission, CAST(r.admission_revision AS TEXT) AS admission_revision, r.reservation, CAST(r.reservation_revision AS TEXT) AS reservation_revision, r.result, CAST(r.result_revision AS TEXT) AS result_revision, CAST(r.result_schema AS TEXT) AS result_schema";
    let (query, params) = match search {
        Lookup::Request(value) => (
            format!(
                "SELECT {COLUMNS}, q.meaning FROM _migra_request q JOIN _migra_run r ON r.id = q.run_id WHERE q.id = ?"
            ),
            vec![value.into()],
        ),
        Lookup::Plan(value) => (
            format!("SELECT {COLUMNS}, NULL AS meaning FROM _migra_run r WHERE r.plan = ?"),
            vec![value.into()],
        ),
        Lookup::Run(value) => (
            format!("SELECT {COLUMNS}, NULL AS meaning FROM _migra_run r WHERE r.id = ?"),
            vec![value.into()],
        ),
        Lookup::Reservation(value) => (
            format!(
                "SELECT {COLUMNS}, NULL AS meaning FROM _migra_run r WHERE r.reservation_id = ?"
            ),
            vec![value.into()],
        ),
        Lookup::LatestCommit => (
            format!(
                "SELECT {COLUMNS}, NULL AS meaning FROM _migra_run r WHERE json_extract(r.result, '$.status') = 'committed' ORDER BY r.result_revision DESC LIMIT 1"
            ),
            vec![],
        ),
        Lookup::History {
            after,
            limit,
            cutoff,
        } => (
            format!(
                "SELECT {COLUMNS}, NULL AS meaning FROM _migra_run r WHERE r.id > ? AND r.admission_revision <= ? ORDER BY r.id LIMIT ?"
            ),
            vec![after.into(), cutoff.to_string(), limit.to_string()],
        ),
    };
    Statement::new(query, params)
}

fn assert_sql(condition: &str, params: Vec<String>) -> Statement {
    Statement::new(
        format!("INSERT INTO _migra_guard (id) VALUES (CASE WHEN {condition} THEN 1 ELSE 0 END)"),
        params,
    )
}

/// Inside a guarded batch: fail the batch unless `condition` holds. The
/// guard row stays in place afterwards.
pub fn check(condition: &str, params: Vec<String>) -> [Statement; 2] {
    [unguard(), assert_sql(condition, params)]
}

fn unguard() -> Statement {
    Statement::sql("DELETE FROM _migra_guard WHERE id = 1")
}

const OWNER_AT_OR_ABOVE: &str = "EXISTS (SELECT 1 FROM _migra_head WHERE id = 1 AND owner = ? AND authority >= ? AND authority < 9223372036854775807)";
const CAS_HEAD: &str = "EXISTS (SELECT 1 FROM _migra_head WHERE id = 1 AND owner = ? AND authority = ? AND authority < 9223372036854775807)";
const TICK: &str = "UPDATE _migra_head SET authority = authority + 1 WHERE id = 1";

pub fn bootstrap(owner: String, bootstrap: String, d1: bool) -> Vec<Statement> {
    vec![
        Statement::sql(CREATE_GUARD),
        Statement::sql(CREATE_HEAD),
        Statement::sql(CREATE_RUN),
        Statement::sql(CREATE_REQUEST),
        assert_sql(
            "NOT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name NOT IN ('_migra_head','_migra_run','_migra_request','_migra_guard') AND name NOT GLOB 'sqlite_*' AND NOT (name = '_cf_KV' AND ? = 'd1'))",
            vec![if d1 { "d1" } else { "sqlite" }.into()],
        ),
        Statement::new(
            "INSERT INTO _migra_head (id, owner, bootstrap, authority, schema_version) VALUES (1, ?, ?, 1, 0)",
            vec![owner, bootstrap],
        ),
        unguard(),
    ]
}

/// Create authority over an existing schema, after `created`. Each condition
/// must hold inside the same transaction, or the guard rolls the whole batch
/// back.
pub fn adopt(
    owner: String,
    bootstrap: String,
    created: Vec<Statement>,
    conditions: Vec<(String, Vec<String>)>,
) -> Vec<Statement> {
    let mut batch = vec![
        Statement::sql(CREATE_GUARD),
        Statement::sql(CREATE_HEAD),
        Statement::sql(CREATE_RUN),
        Statement::sql(CREATE_REQUEST),
    ];
    batch.extend(created);
    for (condition, params) in conditions {
        batch.extend([assert_sql(&condition, params), unguard()]);
    }
    batch.push(Statement::new(
        "INSERT INTO _migra_head (id, owner, bootstrap, authority, schema_version) VALUES (1, ?, ?, 1, 0)",
        vec![owner, bootstrap],
    ));
    batch
}

pub fn admit(
    owner: &str,
    expected: i64,
    id: &str,
    plan: &str,
    record: String,
    request: &str,
    meaning: &str,
) -> Vec<Statement> {
    vec![
        assert_sql(CAS_HEAD, vec![owner.into(), expected.to_string()]),
        Statement::sql(TICK),
        Statement::new(
            "INSERT INTO _migra_run (id, plan, admission, admission_revision) SELECT ?, ?, ?, authority FROM _migra_head WHERE id = 1",
            vec![id.into(), plan.into(), record],
        ),
        register(request, meaning, id),
        unguard(),
    ]
}

fn register(request: &str, meaning: &str, id: &str) -> Statement {
    Statement::new(
        "INSERT INTO _migra_request (id, meaning, run_id) VALUES (?, ?, ?)",
        vec![request.into(), meaning.into(), id.into()],
    )
}

pub fn alias(owner: &str, minimum: i64, request: &str, meaning: &str, id: &str) -> Vec<Statement> {
    vec![
        assert_sql(OWNER_AT_OR_ABOVE, vec![owner.into(), minimum.to_string()]),
        register(request, meaning, id),
        Statement::sql(TICK),
        unguard(),
    ]
}

/// Run statements of [`evidence::add`] in the database of `owner`.
pub fn keep(owner: &str, minimum: i64, statements: Vec<Statement>) -> Vec<Statement> {
    let mut batch = vec![assert_sql(
        OWNER_AT_OR_ABOVE,
        vec![owner.into(), minimum.to_string()],
    )];
    batch.extend(statements);
    batch.push(unguard());
    batch
}

#[derive(Debug, Deserialize)]
pub struct Committed {
    pub id: String,
    pub result: String,
    pub result_revision: String,
}

/// The results of the runs `ids`.
pub fn results(ids: &[String]) -> Statement {
    let marks = vec!["?"; ids.len()].join(", ");
    Statement::new(
        format!(
            "SELECT id, result, CAST(result_revision AS TEXT) AS result_revision FROM _migra_run WHERE result IS NOT NULL AND id IN ({marks})"
        ),
        ids.to_vec(),
    )
}

pub fn reserve(
    owner: &str,
    expected: i64,
    id: &str,
    run_revision: i64,
    request: &str,
    reservation: String,
) -> Vec<Statement> {
    let condition = format!(
        "{CAS_HEAD} AND EXISTS (SELECT 1 FROM _migra_run WHERE id = ? AND admission_revision = ? AND reservation_id IS NULL)"
    );
    vec![
        assert_sql(
            &condition,
            vec![
                owner.into(),
                expected.to_string(),
                id.into(),
                run_revision.to_string(),
            ],
        ),
        Statement::sql(TICK),
        Statement::new(
            "UPDATE _migra_run SET reservation_id = ?, reservation = ?, reservation_revision = (SELECT authority FROM _migra_head WHERE id = 1) WHERE id = ?",
            vec![request.into(), reservation, id.into()],
        ),
        unguard(),
    ]
}

pub struct Effect<'a> {
    pub owner: &'a str,
    pub minimum_authority: i64,
    pub run: &'a str,
    pub reservation: &'a str,
    pub reservation_revision: i64,
}

impl Effect<'_> {
    fn guard(&self, schema: Option<i64>, witness: Option<&Witness>) -> Statement {
        let reservation = "EXISTS (SELECT 1 FROM _migra_run WHERE id = ? AND reservation = ? AND reservation_revision = ? AND result IS NULL)";
        let mut condition = format!("{OWNER_AT_OR_ABOVE} AND {reservation}");
        let mut params = vec![
            self.owner.into(),
            self.minimum_authority.to_string(),
            self.run.into(),
            self.reservation.into(),
            self.reservation_revision.to_string(),
        ];
        if let Some(schema) = schema {
            condition.push_str(" AND EXISTS (SELECT 1 FROM _migra_head WHERE id = 1 AND schema_version = ? AND schema_version < 9223372036854775807)");
            params.push(schema.to_string());
        }
        if let Some(witness) = witness {
            condition.push_str(" AND ");
            condition.push_str(crate::ddl::condition(witness, &mut params));
        }
        assert_sql(&condition, params)
    }

    pub fn apply(
        &self,
        schema: i64,
        witness: &Witness,
        ddl: Statement,
        receipt_identity: String,
    ) -> Vec<Statement> {
        vec![
            self.guard(Some(schema), Some(witness)),
            ddl,
            Statement::sql(
                "UPDATE _migra_head SET authority = authority + 1, schema_version = schema_version + 1 WHERE id = 1",
            ),
            self.terminal(receipt_identity),
            unguard(),
        ]
    }

    /// Run `body` under the fence: the reservation and schema version, then
    /// each condition of `before`. `body` keeps the guard row and checks
    /// through [`check`]; the version and the result commit with it.
    pub fn apply_body(
        &self,
        schema: i64,
        before: Vec<(String, Vec<String>)>,
        body: Vec<Statement>,
        receipt_identity: String,
    ) -> Vec<Statement> {
        let mut batch = vec![self.guard(Some(schema), None)];
        for (condition, params) in before {
            batch.extend(check(&condition, params));
        }
        batch.extend(body);
        batch.push(Statement::sql(
            "UPDATE _migra_head SET authority = authority + 1, schema_version = schema_version + 1 WHERE id = 1",
        ));
        batch.push(self.terminal(receipt_identity));
        batch.push(unguard());
        batch
    }

    pub fn reject(&self, receipt_identity: String) -> Vec<Statement> {
        vec![
            self.guard(None, None),
            Statement::sql(TICK),
            self.terminal(receipt_identity),
            unguard(),
        ]
    }

    fn terminal(&self, result: String) -> Statement {
        Statement::new(
            "UPDATE _migra_run SET result = ?, result_revision = (SELECT authority FROM _migra_head WHERE id = 1), result_schema = (SELECT schema_version FROM _migra_head WHERE id = 1) WHERE id = ?",
            vec![result, self.run.into()],
        )
    }
}
