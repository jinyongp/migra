//! What the database keeps of the runs that changed it, so that any Migra home
//! can continue it. Each body has a name: the ID of a run, or the digest of a
//! document that a run names. Nothing here says that a run committed; that is
//! the result in `_migra_run`.
use crate::{Failure, MAX_PARAMS, MAX_VALUE_BYTES, Row, Statement, journal};
use migra_contracts::{domain::Base64Bytes, raw_core};
use serde::Deserialize;

pub const TABLE: &str = "_migra_evidence";
pub(crate) const CREATE: &str = "CREATE TABLE _migra_evidence (name TEXT NOT NULL, part INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (name, part)) STRICT";
const CREATE_ONCE: &str = "CREATE TABLE IF NOT EXISTS _migra_evidence (name TEXT NOT NULL, part INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (name, part)) STRICT";
/// The text of one statement, so that one request can carry it.
const STATEMENT_BYTES: usize = 1024 * 1024;
/// The text of one answer. D1 returns at most 4 MiB.
const ANSWER_BYTES: usize = 3 * 1024 * 1024;
const PAGE: usize = 10_000;

/// Bodies in the order in which they have to be added.
pub type Bodies = Vec<(String, Vec<u8>)>;

/// One statement for the table and then one for each group of bodies.
pub fn add(bodies: &[(String, Vec<u8>)]) -> Vec<Statement> {
    let mut statements = vec![Statement::sql(CREATE_ONCE)];
    let mut params = Vec::new();
    let mut size = 0;
    for (name, body) in bodies {
        let text = migra_contracts::registry::base64(body);
        // Part 0 says that the body is here, so it comes last.
        for (part, text) in text.as_bytes().chunks(MAX_VALUE_BYTES).enumerate().rev() {
            if params.len() + 3 > MAX_PARAMS || size + text.len() > STATEMENT_BYTES {
                statements.push(insert(std::mem::take(&mut params)));
                size = 0;
            }
            size += text.len();
            let text = String::from_utf8(text.to_vec()).expect("base64 is ASCII");
            params.extend([name.clone(), part.to_string(), text]);
        }
    }
    if !params.is_empty() {
        statements.push(insert(params));
    }
    statements
}

fn insert(params: Vec<String>) -> Statement {
    let rows = vec!["(?, ?, ?)"; params.len() / 3].join(", ");
    Statement::new(
        format!("INSERT OR IGNORE INTO _migra_evidence (name, part, body) VALUES {rows}"),
        params,
    )
}

/// The names of the bodies here, a page after `after` at a time.
pub fn names(after: &str) -> Statement {
    Statement::new(
        format!(
            "SELECT name FROM _migra_evidence WHERE part = 0 AND name > ? ORDER BY name LIMIT {PAGE}"
        ),
        vec![after.into()],
    )
}

/// The IDs of the runs that committed an effect, a page after `after` at a time.
pub fn committed(after: &str) -> Statement {
    Statement::new(
        format!(
            "SELECT id AS name FROM _migra_run WHERE json_extract(result, '$.status') = 'committed' AND id > ? ORDER BY id LIMIT {PAGE}"
        ),
        vec![after.into()],
    )
}

/// The names of one page, and whether another page follows.
pub fn page(rows: Vec<Row>) -> Result<(Vec<String>, bool), Failure> {
    #[derive(Deserialize)]
    struct Name {
        name: String,
    }
    let more = rows.len() == PAGE;
    let names = journal::decode::<Name>(rows)?;
    Ok((names.into_iter().map(|row| row.name).collect(), more))
}

/// The most names that [`parts`] and [`journal::results`] take.
pub const MAX_NAMES: usize = MAX_PARAMS - 2;

#[derive(Deserialize)]
pub struct Part {
    pub name: String,
    pub part: String,
    pub body: String,
    /// How many parts were left before this answer.
    pub remaining: String,
}

/// The parts of `names` after `(name, part)` that fit into one answer. There
/// is always one if any is left.
pub fn parts(names: &[String], (name, part): (&str, &str)) -> Statement {
    let marks = vec!["?"; names.len()].join(", ");
    let mut params = vec![name.into(), part.into()];
    params.extend(names.iter().cloned());
    Statement::new(
        format!(
            "SELECT name, CAST(part AS TEXT) AS part, body, CAST(remaining AS TEXT) AS remaining FROM (SELECT name, part, body, sum(length(body)) OVER (ORDER BY name, part) AS size, count(*) OVER () AS remaining FROM _migra_evidence WHERE (name, part) > (?, CAST(? AS INTEGER)) AND name IN ({marks})) WHERE size <= {ANSWER_BYTES} OR size = length(body) ORDER BY name, part"
        ),
        params,
    )
}

/// The body whose text is `text`, in the order of its parts.
pub fn body(text: String) -> Option<Vec<u8>> {
    let mut budget = raw_core::ValueBudget {
        nodes: 1,
        max_depth: 1,
        string_bytes: text.len(),
    };
    raw_core::base64(&Base64Bytes(text), &mut budget).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_keeps_its_bytes_in_parts_and_its_first_part_comes_last() {
        let large: Vec<u8> = (0..MAX_VALUE_BYTES * 2).map(|byte| byte as u8).collect();
        let bodies = [
            ("small".to_owned(), vec![1, 2]),
            ("large".to_owned(), large),
        ];
        let statements = add(&bodies);
        assert!(statements.iter().all(Statement::within_limits));
        assert!(statements[0].sql.starts_with("CREATE TABLE IF NOT EXISTS"));
        let rows: Vec<_> = (statements[1..].iter())
            .flat_map(|statement| statement.params.as_chunks::<3>().0)
            .collect();
        assert_eq!(rows[0][..2], ["small", "0"]);
        let mut parts: Vec<_> = rows[1..].to_vec();
        assert_eq!(parts.last().unwrap()[1], "0");
        assert!(parts.len() > 2);
        parts.reverse();
        let text = parts.iter().map(|row| row[2].as_str()).collect();
        assert_eq!(body(text).unwrap(), bodies[1].1);
    }

    #[test]
    fn many_small_bodies_share_statements_within_the_limits() {
        let bodies: Vec<_> = (0..100)
            .map(|name| (format!("{name:03}"), vec![name; 100]))
            .collect();
        let statements = add(&bodies);
        assert_eq!(statements.len(), 1 + 100_usize.div_ceil(MAX_PARAMS / 3));
        assert!(statements.iter().all(Statement::within_limits));
        assert_eq!(add(&[]).len(), 1);
    }
}
