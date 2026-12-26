//! Splits an operator's SQL file into statements and refuses the ones that
//! cannot run, one at a time, inside a transaction Migra owns.
//!
//! Text is read by the server's rules, and SQL function bodies are found with
//! the `BEGIN ATOMIC` heuristic psql uses. The one known difference from psql is
//! an `E''` string continued on another line, which psql ends at the line break
//! and the server does not. Each statement is sent through the extended
//! protocol, which accepts a single statement, so a wrong split fails to parse
//! instead of running. The refused kinds are reported before any request; one
//! this list misses is still refused by the server and rolls everything back.

use migra_app::execution::CheckQuery;
use std::{collections::BTreeSet, ops::Range};

pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_STATEMENTS: usize = 65_536;
/// One request to the server, which a session keeps in memory as a whole.
pub const MAX_STATEMENT_BYTES: usize = 1024 * 1024;
pub const MAX_CHECK_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RefusalReason {
    /// More than [`MAX_BYTES`], [`MAX_STATEMENTS`] or [`MAX_STATEMENT_BYTES`].
    TooLarge,
    Nul,
    /// No statement at all.
    Empty,
    /// A quote, comment, parenthesis or function body never ends.
    Unterminated,
    /// A backslash command only psql understands.
    PsqlCommand,
    /// `$1` outside a SQL function body.
    Parameter,
    /// `COPY` needs a file on the server or data the script cannot carry.
    Copy,
    /// Starts, ends or reconfigures the transaction Migra owns.
    TransactionControl,
    /// Runs only outside a transaction block, so it needs its own commit.
    OutsideTransaction,
    /// Outlives or empties the session the statements share.
    Session,
    /// Changes how later text is read: the string or client encoding setting.
    TextSetting,
    /// Creates, drops or renames a schema. Registered schemas always exist.
    Schema,
    /// Changes a role, a membership or a role's settings, which the whole
    /// server shares. Only [`Statements::roles`] has it.
    Role,
    /// Sets a role's password to a string, which the plan and the history
    /// would keep.
    RolePassword,
    /// All that a role owns, databases, subscriptions and servers, which no
    /// schema contains. An extension is in one, so the run decides about it.
    OutsideScope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Refusal {
    pub reason: RefusalReason,
    /// Position among the file's statements, from 1.
    pub statement: usize,
    /// Line in the file, from 1.
    pub line: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Statements {
    /// The byte range of each statement, without its semicolon or the comments
    /// around it.
    pub ranges: Vec<Range<usize>>,
    /// The first statement that needs the permission to change roles. One
    /// inside a `DO` block or a function is not found before it runs.
    pub roles: Option<Refusal>,
}

pub fn statements(sql: &str) -> Result<Statements, Refusal> {
    let mut found: Vec<Range<usize>> = Vec::new();
    let mut roles = None;
    let refuse = |found: &[Range<usize>], reason, at: usize| Refusal {
        reason,
        statement: found.len() + 1,
        line: 1 + sql.as_bytes()[..at].iter().filter(|b| **b == b'\n').count(),
    };
    if sql.len() > MAX_BYTES {
        return Err(refuse(&found, RefusalReason::TooLarge, 0));
    }
    let end = sql.find('\0').unwrap_or(sql.len());
    let mut lexer = Lexer {
        text: &sql[..end],
        at: 0,
    };
    let mut current = Statement::default();
    loop {
        let last = match lexer.next() {
            Ok(Some(token)) if token.kind != Kind::Symbol(b';') || current.open() => {
                current.push(token, sql);
                continue;
            }
            Ok(Some(_)) => false,
            Ok(None) | Err((RefusalReason::Unterminated, _)) if end < sql.len() => {
                return Err(refuse(&found, RefusalReason::Nul, end));
            }
            // pg_dump puts its output between these two, which change nothing
            // about the statements.
            Err((RefusalReason::PsqlCommand, at))
                if current.tokens.is_empty()
                    && ["\\restrict ", "\\unrestrict "]
                        .iter()
                        .any(|command| sql[at..].starts_with(command)) =>
            {
                lexer.skip(|b| b != b'\n' && b != b'\r');
                continue;
            }
            Err((reason, at)) => return Err(refuse(&found, reason, at)),
            Ok(None) => true,
        };
        if let (Some(from), Some(to)) = (current.tokens.first(), current.tokens.last()) {
            let from = from.span.start;
            if current.open() {
                return Err(refuse(&found, RefusalReason::Unterminated, from));
            }
            match current.refused(sql) {
                Some((RefusalReason::Role, at)) => {
                    roles = roles.or_else(|| Some(refuse(&found, RefusalReason::Role, at)));
                }
                Some((reason, at)) => return Err(refuse(&found, reason, at)),
                None => {}
            }
            let to = to.span.end;
            if found.len() == MAX_STATEMENTS || to - from > MAX_STATEMENT_BYTES {
                return Err(refuse(&found, RefusalReason::TooLarge, from));
            }
            found.push(from..to);
        }
        if last {
            break;
        }
        current = Statement::default();
    }
    if found.is_empty() {
        return Err(refuse(&found, RefusalReason::Empty, 0));
    }
    Ok(Statements {
        ranges: found,
        roles,
    })
}

/// The query of a check: one `SELECT`, `WITH` clauses included, that changes
/// nothing itself. The functions it calls and the server decide the rest.
pub fn check(sql: &str) -> Option<CheckQuery> {
    if sql.len() > MAX_CHECK_BYTES {
        return None;
    }
    let Statements { ranges, .. } = statements(sql).ok()?;
    let [range] = ranges.as_slice() else {
        return None;
    };
    let sql = &sql[range.clone()];
    let mut lexer = Lexer { text: sql, at: 0 };
    let mut statement = Statement::default();
    while let Some(token) = lexer.next().ok()? {
        statement.push(token, sql);
    }
    let tokens = statement.tokens;
    // The names of functions are looked up as they are written, so `U&"…"`
    // would hide one.
    let escaped =
        |token: &Token| token.kind == Kind::Name && !sql[token.span.clone()].starts_with('"');
    if tokens.iter().any(escaped) {
        return None;
    }
    let symbol = |at: Option<usize>, symbol| {
        at.and_then(|at| tokens.get(at))
            .is_some_and(|token| token.kind == Kind::Symbol(symbol))
    };
    let word = |at: usize| match tokens[at].kind {
        Kind::Word => sql[tokens[at].span.clone()].to_ascii_uppercase(),
        _ => String::new(),
    };
    let changes = |word: &str| matches!(word, "INSERT" | "UPDATE" | "DELETE" | "MERGE");
    match word(0).as_str() {
        "SELECT" => {}
        "WITH" => {
            // The statement behind the last clause. SELECT is reserved, so it can
            // also follow the names of a SEARCH or CYCLE clause.
            let main = (1..tokens.len())
                .filter(|at| tokens[*at].top)
                .map(|at| (word(at), symbol(at.checked_sub(1), b')')))
                .find_map(|(word, closed)| {
                    let other = changes(&word) || matches!(word.as_str(), "VALUES" | "TABLE");
                    (word == "SELECT" || closed && other).then_some(word)
                })?;
            let clause = |at: &usize| {
                symbol(at.checked_sub(1), b'(')
                    && matches!(word(at.saturating_sub(2)).as_str(), "AS" | "MATERIALIZED")
            };
            if main != "SELECT"
                || (3..tokens.len())
                    .filter(clause)
                    .any(|at| changes(&word(at)))
            {
                return None;
            }
        }
        _ => return None,
    }
    let functions: BTreeSet<_> = (0..tokens.len())
        .filter(|at| symbol(Some(at + 1), b'('))
        .filter_map(|at| {
            let text = &sql[tokens[at].span.clone()];
            match tokens[at].kind {
                Kind::Word => Some(text.to_ascii_lowercase()),
                Kind::Name => {
                    let name = text.strip_prefix('"')?.strip_suffix('"')?;
                    Some(name.replace("\"\"", "\""))
                }
                _ => None,
            }
        })
        .collect();
    Some(CheckQuery {
        sql: sql.to_owned(),
        functions: functions.into_iter().collect(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    /// An unquoted identifier or keyword.
    Word,
    /// A quoted identifier.
    Name,
    /// A string, bit string, dollar-quoted body or number.
    Literal,
    /// `$1`
    Parameter,
    Symbol(u8),
}

#[derive(Clone, Debug)]
struct Token {
    kind: Kind,
    span: Range<usize>,
    /// Outside parentheses and SQL function bodies.
    top: bool,
}

#[derive(Default)]
struct Statement {
    tokens: Vec<Token>,
    /// The first four words, which tell whether this creates a routine.
    head: Vec<String>,
    parentheses: usize,
    /// `BEGIN` and `CASE` in a routine's SQL body, each closed by `END`.
    blocks: usize,
}

impl Statement {
    fn open(&self) -> bool {
        self.parentheses > 0 || self.blocks > 0
    }

    fn push(&mut self, mut token: Token, sql: &str) {
        let inside = self.open();
        match token.kind {
            Kind::Symbol(b'(') => self.parentheses += 1,
            Kind::Symbol(b')') => self.parentheses = self.parentheses.saturating_sub(1),
            Kind::Word => {
                let word = sql[token.span.clone()].to_ascii_uppercase();
                if self.head.len() < 4 {
                    self.head.push(word.clone());
                }
                if self.parentheses == 0 && self.creates_routine() {
                    match word.as_str() {
                        "BEGIN" => self.blocks += 1,
                        "CASE" if self.blocks > 0 => self.blocks += 1,
                        "END" => self.blocks = self.blocks.saturating_sub(1),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        token.top = !inside && !self.open();
        self.tokens.push(token);
    }

    fn creates_routine(&self) -> bool {
        let head: Vec<_> = self.head.iter().map(String::as_str).collect();
        matches!(
            head.as_slice(),
            ["CREATE", "FUNCTION" | "PROCEDURE", ..]
                | ["CREATE", "OR", "REPLACE", "FUNCTION" | "PROCEDURE"]
        )
    }

    /// Why this statement cannot run in Migra's transaction, and where.
    fn refused(&self, sql: &str) -> Option<(RefusalReason, usize)> {
        let start = self.tokens.first()?.span.start;
        // Words and symbols outside parentheses; quoted text only keeps its place.
        let text = |token: &Token| match token.kind {
            Kind::Word | Kind::Symbol(_) => sql[token.span.clone()].to_ascii_uppercase(),
            _ => String::new(),
        };
        let words: Vec<String> = self.tokens.iter().filter(|t| t.top).map(text).collect();
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        // Routine bodies and prepared statements declare their own parameters.
        if !self.creates_routine()
            && words.first() != Some(&"PREPARE")
            && let Some(token) = self.tokens.iter().find(|t| t.kind == Kind::Parameter)
        {
            return Some((RefusalReason::Parameter, token.span.start));
        }
        // A reserved word, so a bare one is always the option.
        let concurrently = self.tokens.iter().any(|t| text(t) == "CONCURRENTLY");
        let reason = match words.as_slice() {
            [
                "BEGIN" | "START" | "COMMIT" | "END" | "ROLLBACK" | "ABORT" | "SAVEPOINT"
                | "RELEASE",
                ..,
            ]
            | ["PREPARE" | "SET", "TRANSACTION", ..]
            | [
                "SET",
                "LOCAL" | "SESSION",
                "TRANSACTION" | "CHARACTERISTICS",
                ..,
            ] => RefusalReason::TransactionControl,
            ["COPY", ..] => RefusalReason::Copy,
            ["VACUUM", ..]
            | ["ALTER", "SYSTEM", ..]
            | ["CREATE" | "DROP", "DATABASE" | "TABLESPACE", ..]
            | ["REINDEX", "DATABASE" | "SYSTEM" | "SCHEMA", ..] => {
                RefusalReason::OutsideTransaction
            }
            ["CREATE", "INDEX" | "UNIQUE", ..]
            | ["DROP", "INDEX", ..]
            | ["ALTER", "TABLE", ..]
            | ["REINDEX", ..]
                if concurrently =>
            {
                RefusalReason::OutsideTransaction
            }
            ["DISCARD" | "DEALLOCATE" | "LISTEN" | "UNLISTEN", ..] => RefusalReason::Session,
            ["CREATE", "SCHEMA", rest @ ..] if !rest.starts_with(&["IF", "NOT"]) => {
                RefusalReason::Schema
            }
            ["DROP", "SCHEMA", ..] => RefusalReason::Schema,
            ["ALTER", "SCHEMA", rest @ ..] if rest.contains(&"RENAME") => RefusalReason::Schema,
            [
                "CREATE" | "ALTER" | "DROP",
                "SERVER" | "DATABASE" | "TABLESPACE" | "SUBSCRIPTION",
                ..,
            ]
            | ["DROP" | "REASSIGN", "OWNED", ..]
            | [
                "CREATE" | "ALTER" | "DROP",
                "USER",
                "MAPPING",
                "FOR" | "IF",
                ..,
            ]
            // The settings of every role are those of the server or a database.
            | ["ALTER", "ROLE" | "USER", "ALL", ..] => RefusalReason::OutsideScope,
            ["CREATE" | "ALTER", "ROLE" | "USER" | "GROUP", ..] if self.sets_password(sql) => {
                RefusalReason::RolePassword
            }
            ["CREATE" | "ALTER" | "DROP", "ROLE" | "USER" | "GROUP", ..] => RefusalReason::Role,
            [
                verb @ ("GRANT" | "REVOKE" | "COMMENT" | "SECURITY"),
                rest @ ..,
            ] => outside_scope(verb, rest)?,
            ["SET", ..] if self.changes_text(sql) => RefusalReason::TextSetting,
            _ => return None,
        };
        Some((reason, start))
    }

    /// `PASSWORD` with a string, and not `PASSWORD NULL`.
    fn sets_password(&self, sql: &str) -> bool {
        self.tokens.windows(2).any(|pair| {
            pair[0].kind == Kind::Word
                && sql[pair[0].span.clone()].eq_ignore_ascii_case("PASSWORD")
                && pair[1].kind == Kind::Literal
        })
    }

    /// `SET` of a setting the split or the driver depends on, to another value.
    fn changes_text(&self, sql: &str) -> bool {
        let mut texts = self.tokens[1..].iter().map(|token| {
            sql[token.span.clone()]
                .trim_matches(['\'', '"'])
                .to_ascii_uppercase()
        });
        let mut name = texts.next().unwrap_or_default();
        if matches!(name.as_str(), "LOCAL" | "SESSION") {
            name = texts.next().unwrap_or_default();
        }
        let mut value = texts.next().unwrap_or_default();
        if matches!(value.as_str(), "TO" | "=") {
            value = texts.next().unwrap_or_default();
        }
        match name.as_str() {
            "STANDARD_CONFORMING_STRINGS" => {
                !matches!(value.as_str(), "ON" | "TRUE" | "YES" | "1" | "DEFAULT")
            }
            "CLIENT_ENCODING" | "NAMES" => !matches!(
                value.replace(['-', '_'], "").as_str(),
                "UTF8" | "UNICODE" | "DEFAULT"
            ),
            _ => false,
        }
    }
}

/// Why the object after `ON` is refused when it belongs to the cluster or the
/// whole database. Without `ON`, `GRANT` and `REVOKE` change role membership.
fn outside_scope(verb: &str, rest: &[&str]) -> Option<RefusalReason> {
    let grants = matches!(verb, "GRANT" | "REVOKE");
    let Some(on) = rest.iter().position(|word| *word == "ON") else {
        return grants.then_some(RefusalReason::Role);
    };
    let outside = match &rest[on + 1..] {
        ["FOREIGN", "SERVER" | "DATA", ..] => true,
        // A table can have one of these names; then no other name follows it.
        ["DATABASE" | "TABLESPACE" | "PARAMETER", next, ..] if grants => {
            !matches!(*next, "TO" | "FROM" | "," | ".")
        }
        ["ROLE", ..] if !grants => return Some(RefusalReason::Role),
        ["DATABASE" | "TABLESPACE" | "SERVER", ..] => !grants,
        _ => false,
    };
    outside.then_some(RefusalReason::OutsideScope)
}

struct Lexer<'a> {
    text: &'a str,
    at: usize,
}

type Stop = (RefusalReason, usize);

impl Lexer<'_> {
    fn byte(&self, offset: usize) -> Option<u8> {
        self.text.as_bytes().get(self.at + offset).copied()
    }

    /// Whether these bytes come next. The position may be inside a character.
    fn ahead(&self, bytes: &[u8]) -> bool {
        self.text.as_bytes()[self.at..].starts_with(bytes)
    }

    fn next(&mut self) -> Result<Option<Token>, Stop> {
        self.blank()?;
        let start = self.at;
        let Some(first) = self.byte(0) else {
            return Ok(None);
        };
        let kind = match first {
            b'\\' => return Err((RefusalReason::PsqlCommand, start)),
            b'\'' => {
                self.quoted(b'\'')?;
                Kind::Literal
            }
            b'"' => {
                self.quoted(b'"')?;
                Kind::Name
            }
            b'$' => self.dollar()?,
            b'0'..=b'9' => {
                self.skip(|b| b.is_ascii_digit());
                // `1a$$` is one malformed number, but `1$$` starts a string.
                if self.byte(0).is_some_and(starts) {
                    self.skip(continues);
                }
                Kind::Literal
            }
            _ if starts(first) => self.word()?,
            _ => {
                self.at += 1;
                Kind::Symbol(first)
            }
        };
        Ok(Some(Token {
            kind,
            span: start..self.at,
            top: false,
        }))
    }

    fn skip(&mut self, accepts: impl Fn(u8) -> bool) {
        while self.byte(0).is_some_and(&accepts) {
            self.at += 1;
        }
    }

    /// Whitespace and comments. Block comments nest.
    fn blank(&mut self) -> Result<(), Stop> {
        loop {
            self.skip(space);
            if self.ahead(b"--") {
                self.skip(|b| b != b'\n' && b != b'\r');
            } else if self.ahead(b"/*") {
                let start = self.at;
                let mut depth = 0;
                loop {
                    if self.ahead(b"/*") {
                        depth += 1;
                        self.at += 2;
                    } else if self.ahead(b"*/") {
                        depth -= 1;
                        self.at += 2;
                    } else if self.byte(0).is_some() {
                        self.at += 1;
                    } else {
                        return Err((RefusalReason::Unterminated, start));
                    }
                    if depth == 0 {
                        break;
                    }
                }
            } else {
                return Ok(());
            }
        }
    }

    /// Up to the closing quote; a doubled quote stays inside.
    fn quoted(&mut self, quote: u8) -> Result<(), Stop> {
        let start = self.at;
        self.at += 1;
        loop {
            self.skip(|b| b != quote);
            if self.byte(0).is_none() {
                return Err((RefusalReason::Unterminated, start));
            }
            self.at += 1;
            if self.byte(0) != Some(quote) {
                return Ok(());
            }
            self.at += 1;
        }
    }

    /// An `E''` string from its quote, where a backslash escapes the next byte.
    fn escaped(&mut self) -> Result<(), Stop> {
        let start = self.at;
        self.at += 1;
        loop {
            match self.byte(0) {
                None => return Err((RefusalReason::Unterminated, start)),
                Some(b'\\') => self.at += if self.byte(1).is_some() { 2 } else { 1 },
                Some(b'\'') if self.byte(1) == Some(b'\'') => self.at += 2,
                Some(b'\'') => {
                    self.at += 1;
                    let end = self.at;
                    if !self.continued() {
                        self.at = end;
                        return Ok(());
                    }
                }
                Some(_) => self.at += 1,
            }
        }
    }

    /// Whether a string goes on after a line break, with the same escapes.
    /// Leaves the position after the opening quote of the next part.
    fn continued(&mut self) -> bool {
        let from = self.at;
        loop {
            self.skip(space);
            if !self.ahead(b"--") {
                break;
            }
            self.skip(|b| b != b'\n' && b != b'\r');
        }
        let broken = self.text[from..self.at].contains(['\n', '\r']);
        let more = broken && self.byte(0) == Some(b'\'');
        self.at += usize::from(more);
        more
    }

    fn word(&mut self) -> Result<Kind, Stop> {
        let start = self.at;
        self.skip(continues);
        match (&self.text[start..self.at], self.byte(0), self.byte(1)) {
            ("e" | "E", Some(b'\''), _) => {
                self.escaped()?;
                Ok(Kind::Literal)
            }
            ("u" | "U", Some(b'&'), Some(quote @ (b'\'' | b'"'))) => {
                self.at += 1;
                self.quoted(quote)?;
                Ok(if quote == b'"' {
                    Kind::Name
                } else {
                    Kind::Literal
                })
            }
            _ => Ok(Kind::Word),
        }
    }

    /// `$1`, `$tag$ … $tag$`, or a lone dollar sign.
    fn dollar(&mut self) -> Result<Kind, Stop> {
        let start = self.at;
        self.at += 1;
        if self.byte(0).is_some_and(|b| b.is_ascii_digit()) {
            self.skip(|b| b.is_ascii_digit());
            return Ok(Kind::Parameter);
        }
        if self.byte(0).is_some_and(starts) {
            self.skip(|b| continues(b) && b != b'$');
        }
        if self.byte(0) != Some(b'$') {
            self.at = start + 1;
            return Ok(Kind::Symbol(b'$'));
        }
        self.at += 1;
        let tag = &self.text[start..self.at];
        match self.text[self.at..].find(tag) {
            Some(length) => {
                self.at += length + tag.len();
                Ok(Kind::Literal)
            }
            None => Err((RefusalReason::Unterminated, start)),
        }
    }
}

fn space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn starts(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || !byte.is_ascii()
}

fn continues(byte: u8) -> bool {
    starts(byte) || byte.is_ascii_digit() || byte == b'$'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(sql: &str) -> Vec<&str> {
        let found = statements(sql).unwrap_or_else(|refusal| panic!("{sql}: {refusal:?}"));
        assert_eq!(found.roles, None, "{sql}");
        found.ranges.into_iter().map(|span| &sql[span]).collect()
    }

    #[test]
    fn statements_end_where_psql_ends_them() {
        for (sql, expected) in [
            ("SELECT 1", vec!["SELECT 1"]),
            (
                "-- first\nSELECT 1 ; ;\n/* a /* nested; */ b; */ SELECT 2 -- last; one\n;",
                vec!["SELECT 1", "SELECT 2"],
            ),
            (
                "SELECT 'a;''b', \"c;\"\"d\"; SELECT 2",
                vec!["SELECT 'a;''b', \"c;\"\"d\"", "SELECT 2"],
            ),
            // A backslash escapes only in an E'' string, which can go on after
            // a line break.
            (r"SELECT 'a\'; SELECT 2", vec![r"SELECT 'a\'", "SELECT 2"]),
            (
                "SELECT e'a\\';b' -- c\n 'd\\';e'; SELECT 2",
                vec!["SELECT e'a\\';b' -- c\n 'd\\';e'", "SELECT 2"],
            ),
            (
                "SELECT E'a' 'b\\'; SELECT 2",
                vec!["SELECT E'a' 'b\\'", "SELECT 2"],
            ),
            (
                r#"SELECT U&'\0041;' AS U&"b;"; SELECT 2"#,
                vec![r#"SELECT U&'\0041;' AS U&"b;""#, "SELECT 2"],
            ),
            (
                "DO $$ BEGIN PERFORM 1; END $$; DO $한$ BEGIN PERFORM '$$;'; END $한$; SELECT 3",
                vec![
                    "DO $$ BEGIN PERFORM 1; END $$",
                    "DO $한$ BEGIN PERFORM '$$;'; END $한$",
                    "SELECT 3",
                ],
            ),
            // A dollar sign continues a name but not a number.
            (
                "SELECT a$b$; SELECT 1_0$b$; SELECT 1$$;$$",
                vec!["SELECT a$b$", "SELECT 1_0$b$", "SELECT 1$$;$$"],
            ),
            (
                "CREATE RULE r AS ON INSERT TO t DO (SELECT 1; SELECT 2); SELECT 3",
                vec![
                    "CREATE RULE r AS ON INSERT TO t DO (SELECT 1; SELECT 2)",
                    "SELECT 3",
                ],
            ),
            (
                "CREATE OR REPLACE FUNCTION f(a int) RETURNS int BEGIN ATOMIC \
                 SELECT CASE WHEN $1 > 0 THEN 1 END; SELECT 2; END; SELECT 3",
                vec![
                    "CREATE OR REPLACE FUNCTION f(a int) RETURNS int BEGIN ATOMIC \
                     SELECT CASE WHEN $1 > 0 THEN 1 END; SELECT 2; END",
                    "SELECT 3",
                ],
            ),
            // The lines pg_dump puts around its output.
            (
                "-- dump\n\\restrict aB1;\n\nSELECT 1;\n\\unrestrict aB1;\n",
                vec!["SELECT 1"],
            ),
        ] {
            assert_eq!(split(sql), expected, "{sql}");
        }
    }

    #[test]
    fn statements_that_only_look_refused_are_kept() {
        for sql in [
            "CREATE TABLE concurrently_built (\"commit\" int)",
            "CREATE INDEX i ON t (a) WHERE b = 'CONCURRENTLY'",
            "REFRESH MATERIALIZED VIEW CONCURRENTLY v",
            "PREPARE p AS SELECT $1",
            "CREATE SCHEMA IF NOT EXISTS app",
            "ALTER SCHEMA app OWNER TO owner",
            "SET LOCAL lock_timeout = '5s'",
            "SET client_encoding = 'UTF8'",
            "SET standard_conforming_strings = on",
            "SET ROLE owner",
            "GRANT SELECT (label) ON app.items TO reader",
            "GRANT SELECT ON parameter, role, database TO reader",
            "REVOKE ALL ON database FROM reader",
            "ALTER DEFAULT PRIVILEGES IN SCHEMA app GRANT SELECT ON TABLES TO reader",
            "COMMENT ON FOREIGN TABLE t IS 'x'",
            "CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA app",
            "COMMENT ON EXTENSION pgcrypto IS 'x'",
        ] {
            assert_eq!(split(sql), [sql]);
        }
    }

    #[test]
    fn refusals_name_the_statement_and_line() {
        use RefusalReason::*;
        for (reason, sqls) in [
            (Nul, &["SELECT '\0'", "SELECT 1\0"][..]),
            (
                Unterminated,
                &[
                    "SELECT 'a",
                    "SELECT E'a\\'",
                    "SELECT \"a",
                    "DO $a$ $b$",
                    "/* /* */",
                    "SELECT (1;",
                    "CREATE FUNCTION f() RETURNS int BEGIN ATOMIC SELECT 1;",
                ],
            ),
            (
                PsqlCommand,
                &[
                    "\\connect other",
                    "\\restricted a",
                    "SELECT 1 \\gexec",
                    "SELECT 1 \\restrict a",
                ],
            ),
            (Parameter, &["SELECT $1"]),
            (Copy, &["COPY t FROM STDIN", "copy t to '/tmp/t'"]),
            (
                TransactionControl,
                &[
                    "BEGIN",
                    "START TRANSACTION",
                    "commit",
                    "END",
                    "ROLLBACK TO a",
                    "ABORT",
                    "SAVEPOINT a",
                    "RELEASE a",
                    "PREPARE TRANSACTION 'a'",
                    "COMMIT PREPARED 'a'",
                    "SET TRANSACTION READ ONLY",
                    "SET LOCAL TRANSACTION READ ONLY",
                    "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
                ],
            ),
            (
                OutsideTransaction,
                &[
                    "VACUUM t",
                    "ALTER SYSTEM SET a = 1",
                    "CREATE DATABASE a",
                    "DROP TABLESPACE a",
                    "CREATE UNIQUE INDEX CONCURRENTLY i ON t (a)",
                    "DROP INDEX CONCURRENTLY i",
                    "REINDEX (CONCURRENTLY) TABLE t",
                    "REINDEX (VERBOSE) SCHEMA app",
                    "ALTER TABLE t DETACH PARTITION p CONCURRENTLY",
                ],
            ),
            (Session, &["DISCARD ALL", "DEALLOCATE a", "LISTEN a"]),
            (
                TextSetting,
                &[
                    "SET standard_conforming_strings = off",
                    "SET SESSION \"client_encoding\" TO 'LATIN1'",
                    "SET NAMES 'SQL_ASCII'",
                ],
            ),
            (
                Schema,
                &[
                    "CREATE SCHEMA app",
                    "DROP SCHEMA IF EXISTS app",
                    "ALTER SCHEMA app RENAME TO other",
                ],
            ),
            (
                OutsideScope,
                &[
                    "ALTER DATABASE a SET search_path = app",
                    "ALTER ROLE ALL SET search_path = app",
                    "ALTER USER ALL IN DATABASE a RESET ALL",
                    "CREATE SERVER s FOREIGN DATA WRAPPER w",
                    "CREATE USER MAPPING IF NOT EXISTS FOR a SERVER s",
                    "DROP USER MAPPING FOR a SERVER s",
                    "GRANT CONNECT ON DATABASE \"a\" TO reader",
                    "GRANT SET ON PARAMETER work_mem TO reader",
                    "REVOKE USAGE ON FOREIGN SERVER s FROM reader",
                    "COMMENT ON DATABASE a IS 'x'",
                    "REASSIGN OWNED BY a TO b",
                    "DROP OWNED BY a",
                    "ALTER SUBSCRIPTION s DISABLE",
                ],
            ),
            (
                RolePassword,
                &[
                    "CREATE ROLE a LOGIN PASSWORD 'x'",
                    "ALTER USER a WITH ENCRYPTED PASSWORD $$x$$",
                    "CREATE ROLE a password E'x' VALID UNTIL 'infinity'",
                ],
            ),
        ] {
            for sql in sqls {
                let file = format!("SELECT 1;\nSELECT 2;\n{sql}");
                assert_eq!(
                    statements(&file),
                    Err(Refusal {
                        reason,
                        statement: 3,
                        line: 3
                    }),
                    "{sql}"
                );
            }
        }
        for sql in ["", " ; -- nothing\n;"] {
            assert_eq!(statements(sql).unwrap_err().reason, Empty);
        }
    }

    #[test]
    fn the_first_statement_that_changes_roles_is_named() {
        for sql in [
            "CREATE ROLE a NOLOGIN",
            "CREATE USER mapping",
            "CREATE ROLE password LOGIN PASSWORD NULL",
            "ALTER ROLE \"all\" SET search_path = app",
            "ALTER USER a IN DATABASE b RESET work_mem",
            "ALTER GROUP a ADD USER b",
            "DROP ROLE IF EXISTS a",
            "GRANT owner TO reader WITH ADMIN OPTION",
            "REVOKE INHERIT OPTION FOR owner FROM reader",
            "COMMENT ON ROLE a IS 'x'",
            "SECURITY LABEL FOR p ON ROLE a IS 'x'",
        ] {
            let found = statements(&format!("SELECT 1;\n{sql};\nDROP ROLE b")).unwrap();
            let first = Refusal {
                reason: RefusalReason::Role,
                statement: 2,
                line: 2,
            };
            assert_eq!((found.ranges.len(), found.roles), (3, Some(first)), "{sql}");
        }
    }

    #[test]
    fn a_check_is_one_query_that_only_reads() {
        // A keyword before a parenthesis counts as a name. No function has it.
        for (sql, functions) in [
            ("SELECT true", &[][..]),
            (
                "-- none twice\nselect NOT EXISTS (SELECT FROM app.items GROUP BY key \
                 HAVING count(*) > 1);\n",
                &["count", "exists"],
            ),
            (
                "WITH RECURSIVE a (n) AS MATERIALIZED (SELECT 1), b AS (SELECT 2) \
                 SELECT app.\"Total\"(n) = \"a\"\"\" (2) FROM a, b",
                &["Total", "a", "a\"", "as", "materialized"],
            ),
            // Names and text that only look like a change.
            (
                "WITH delete AS (SELECT 'INSERT' AS update) \
                 SELECT count(delete.update) = 1 FROM delete",
                &["as", "count"],
            ),
            // The main query follows the names of these clauses.
            (
                "WITH RECURSIVE t(id, parent) AS (SELECT 1, 2 UNION ALL SELECT id, parent FROM t) \
                 SEARCH DEPTH FIRST BY id SET ord CYCLE id SET looped USING path \
                 SELECT NOT EXISTS (SELECT FROM t WHERE looped)",
                &["as", "exists", "t"],
            ),
        ] {
            let found = check(sql).unwrap_or_else(|| panic!("{sql}"));
            assert_eq!(found.functions, functions, "{sql}");
            assert!(!found.sql.ends_with([';', '\n']) && !found.sql.starts_with('-'));
        }
        let long = format!("SELECT '{}' = ''", "a".repeat(MAX_CHECK_BYTES));
        for sql in [
            "",
            "SELECT true; SELECT true",
            "SELECT $1",
            "SELECT 'a",
            "VALUES (true)",
            "TABLE t",
            "(SELECT true)",
            "UPDATE t SET a = 1 RETURNING true",
            "EXPLAIN SELECT true",
            "WITH a AS (SELECT 1) DELETE FROM t RETURNING true",
            "WITH a AS (SELECT 1) VALUES (true)",
            "WITH a AS (DELETE FROM t RETURNING 1) SELECT true FROM a",
            "WITH a AS NOT MATERIALIZED (insert INTO t VALUES (1) RETURNING 1) SELECT true",
            "SELECT U&\"pg\\005fadvisory_lock\"(1) IS NULL",
            &long,
        ] {
            assert_eq!(check(sql), None, "{sql}");
        }
    }

    #[test]
    fn limits_apply_to_the_file_and_its_statements() {
        let many = "SELECT 1;".repeat(MAX_STATEMENTS);
        assert_eq!(statements(&many).unwrap().ranges.len(), MAX_STATEMENTS);
        let refusal = statements(&(many + "SELECT 1")).unwrap_err();
        assert_eq!(
            (refusal.reason, refusal.statement),
            (RefusalReason::TooLarge, MAX_STATEMENTS + 1)
        );
        let long = |bytes: usize| format!("SELECT '{}'", "a".repeat(bytes - "SELECT ''".len()));
        let longest = long(MAX_STATEMENT_BYTES);
        assert_eq!(statements(&longest).unwrap().ranges.len(), 1);
        let refusal = statements(&format!("SELECT 1; {longest}2")).unwrap_err();
        assert_eq!(
            (refusal.reason, refusal.statement),
            (RefusalReason::TooLarge, 2)
        );
        let file = format!("{longest};\n").repeat(MAX_BYTES / MAX_STATEMENT_BYTES);
        assert_eq!(
            statements(&file).unwrap_err().reason,
            RefusalReason::TooLarge
        );
    }
}
