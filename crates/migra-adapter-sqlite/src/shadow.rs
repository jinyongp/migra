//! An in-memory SQLite database that replays fixed SQL files before they
//! reach a target.
//!
//! Each file runs in one transaction with foreign keys on. Statements are
//! prepared one at a time and run before the next is read, so later statements
//! see earlier DDL. Rows they write are not kept: the shadow has the schema of
//! the target and not its rows. The text sent to a target is the exact span
//! SQLite prepared; a file that the engine would read differently is refused.
use fallible_iterator::FallibleIterator;
use migra_sqlite_schema::{
    Statement,
    catalog::{self, Catalog, Entry},
    ledger,
};
use rusqlite::{
    Batch, Connection, OpenFlags,
    hooks::{AuthAction, AuthContext, Authorization},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, PoisonError},
};

/// 1-based line and byte column of a statement in the original file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    CreateTable,
    CreateIndex,
    CreateView,
    CreateTrigger,
    AlterTable,
    DropTable,
    DropIndex,
    DropView,
    DropTrigger,
    Insert,
    Update,
    Delete,
    ForeignKeys(bool),
    DeferForeignKeys(bool),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileStatement {
    pub position: Position,
    pub kind: Kind,
    /// The span to send, byte for byte as it appears in the file.
    pub sql: String,
    /// For `PRAGMA defer_foreign_keys = OFF`, the tables a foreign key check
    /// before it reads (see [`FileReport::checked`]); empty otherwise.
    pub checked: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Cascade,
    SetNull,
    SetDefault,
}

/// Rows of `child` that a `DROP TABLE parent` at `position` would delete or
/// change through the foreign key `ON DELETE` action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CascadePair {
    pub parent: String,
    pub child: String,
    pub action: Action,
    pub position: Position,
    /// The foreign key columns of `child`, each with its default expression
    /// as `sqlite_schema` spells it (`None` for no default).
    pub columns: Vec<(String, Option<String>)>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileReport {
    pub before: Catalog,
    pub after: Catalog,
    pub statements: Vec<FileStatement>,
    pub cascades: Vec<CascadePair>,
    /// The tables a foreign key check after the file reads: each table with a
    /// foreign key whose rows or definition the file may have changed, or
    /// whose parent it may have changed. A table changes when the file
    /// writes it, creates, drops, renames or rebuilds it, or changes a parent
    /// it refers to with a `CASCADE`, `SET NULL` or `SET DEFAULT` action.
    /// Other tables keep their rows and parents, so the file leaves no
    /// violation there.
    pub checked: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    Encoding,
    Nul,
    Parameter,
    /// The prepared text is not the next span of the file.
    Span,
    /// A statement kind outside the allowed list.
    Kind,
    /// A direct reference to an engine, Migra, platform or ledger name.
    Protected,
    /// The authorizer refused an action, including one a view or trigger
    /// would take.
    Denied,
    /// DML that returns rows.
    Rows,
    /// The file's statements ran past the replay's instruction budget.
    Budget,
    /// The engine refused the statement or the commit.
    Engine,
    Schema,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileRefusal {
    pub reason: Reason,
    pub position: Option<Position>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShadowError {
    Engine,
    Schema,
}

/// Virtual machine instructions between progress checks.
const CHECK_INTERVAL: i32 = 1_000;
/// Checks one file's statements may take, about 20 million instructions.
/// Real migrations stay far below it; a runaway recursive query stops here
/// instead of holding planning or growing the in-memory database.
const FILE_BUDGET: u64 = 20_000;

#[derive(Default)]
struct Mode {
    business: bool,
    /// Progress checks left for the current file's statements.
    budget: u64,
    protected: Vec<String>,
    /// Tables the file's statements write or change, in ASCII lower case.
    written: BTreeSet<String>,
}

pub struct Shadow {
    connection: Connection,
    mode: Arc<Mutex<Mode>>,
}

fn protected_name(name: &str, ledgers: &[String]) -> bool {
    let prefix = |p: &str| {
        name.as_bytes()
            .get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p.as_bytes()))
    };
    prefix("_migra_")
        || prefix("sqlite_")
        || prefix("_cf_")
        || ledgers
            .iter()
            .any(|ledger| ledger.eq_ignore_ascii_case(name))
}

/// `sqlite_autoindex_<table>_<n>`, the name SQLite gives the index of a
/// constraint on `table`.
fn automatic_index(index: &str, table: &str) -> bool {
    let prefix = "sqlite_autoindex_";
    index
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        && index[prefix.len()..]
            .rsplit_once('_')
            .is_some_and(|(name, n)| {
                name == table && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())
            })
}

fn authorize(mode: &Mutex<Mode>, context: AuthContext<'_>) -> Authorization {
    let mut mode = mode.lock().unwrap_or_else(PoisonError::into_inner);
    if !mode.business {
        return Authorization::Allow;
    }
    let catalog = |name: &str| {
        [
            "sqlite_master",
            "sqlite_schema",
            "sqlite_temp_master",
            "sqlite_temp_schema",
        ]
        .iter()
        .any(|table| name.eq_ignore_ascii_case(table))
    };
    // `ALTER TABLE ... DROP COLUMN` passes the column where other actions
    // pass the database; that action names its database itself.
    if let AuthAction::AlterTable {
        database_name,
        table_name,
    } = context.action
    {
        return if database_name.eq_ignore_ascii_case("main")
            && !protected_name(table_name, &mode.protected)
        {
            mode.written.insert(table_name.to_ascii_lowercase());
            Authorization::Allow
        } else {
            Authorization::Deny
        };
    }
    if context
        .database_name
        .is_some_and(|name| !name.eq_ignore_ascii_case("main"))
    {
        // `ALTER TABLE ... RENAME` checks the TEMP catalog for references.
        // TEMP objects cannot exist here, so reading it changes nothing.
        return match context.action {
            AuthAction::Read { table_name, .. } | AuthAction::Update { table_name, .. }
                if context.database_name == Some("temp") && catalog(table_name) =>
            {
                Authorization::Allow
            }
            _ => Authorization::Deny,
        };
    }
    // SQLite checks its own catalog writes for ordinary DDL; user SQL that
    // names the catalog is refused by the token check. The same holds for
    // `sqlite_sequence`, which SQLite creates with the first `AUTOINCREMENT`
    // table and renames or clears with that table.
    let engine = |name: &str| catalog(name) || name.eq_ignore_ascii_case("sqlite_sequence");
    let guarded = |name: &str| !engine(name) && protected_name(name, &mode.protected);
    let allowed = match context.action {
        AuthAction::CreateTable { table_name }
        | AuthAction::DropTable { table_name }
        | AuthAction::Insert { table_name }
        | AuthAction::Delete { table_name }
        | AuthAction::Read { table_name, .. }
        | AuthAction::Update { table_name, .. }
        | AuthAction::AlterTable { table_name, .. } => !guarded(table_name),
        AuthAction::CreateIndex {
            index_name,
            table_name,
        }
        | AuthAction::DropIndex {
            index_name,
            table_name,
        } => {
            // SQLite checks the index a `UNIQUE` or `PRIMARY KEY` constraint
            // creates under its own name.
            (!guarded(index_name) || automatic_index(index_name, table_name))
                && !guarded(table_name)
        }
        AuthAction::CreateTrigger {
            trigger_name,
            table_name,
        }
        | AuthAction::DropTrigger {
            trigger_name,
            table_name,
        } => !guarded(trigger_name) && !guarded(table_name),
        AuthAction::CreateView { view_name } | AuthAction::DropView { view_name } => {
            !guarded(view_name)
        }
        // `CREATE INDEX` builds the index through this check; a `REINDEX`
        // statement is refused by kind.
        AuthAction::Reindex { index_name } => !guarded(index_name),
        // A file's own PRAGMA statements are limited by kind. `quick_check`
        // comes from `ALTER TABLE ... ADD COLUMN`, which checks the existing
        // rows against a new `CHECK` or `NOT NULL` constraint, and
        // `foreign_key_check` from the read-only `pragma_foreign_key_check`
        // a file's own guard may query.
        AuthAction::Pragma { pragma_name, .. } => [
            "foreign_keys",
            "defer_foreign_keys",
            "quick_check",
            "foreign_key_check",
        ]
        .iter()
        .any(|name| pragma_name.eq_ignore_ascii_case(name)),
        AuthAction::Function { function_name } => {
            !function_name.eq_ignore_ascii_case("load_extension")
        }
        AuthAction::Select | AuthAction::Recursive => true,
        _ => false,
    };
    // Every table whose rows or definition a statement may change, including
    // through triggers it fires; a foreign key check reads them.
    if let AuthAction::CreateTable { table_name }
    | AuthAction::DropTable { table_name }
    | AuthAction::Insert { table_name }
    | AuthAction::Delete { table_name }
    | AuthAction::Update { table_name, .. } = context.action
        && allowed
        && !engine(table_name)
    {
        mode.written.insert(table_name.to_ascii_lowercase());
    }
    if allowed {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Token {
    Word(String),
    /// A `"x"`, `` `x` `` or `[x]` identifier.
    Quoted(String),
    /// A `'x'` string, which SQLite also reads as a name where it expects one.
    Literal(String),
    Punct(char),
}

/// Split SQL into tokens and their byte offsets, without trivia.
fn tokens(sql: &str) -> Option<Vec<(usize, Token)>> {
    let bytes = sql.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    let quoted = |i: usize, close: u8, doubled: bool| -> Option<(usize, String)> {
        let mut text = Vec::new();
        let mut j = i + 1;
        loop {
            let byte = *bytes.get(j)?;
            if byte == close {
                if doubled && bytes.get(j + 1) == Some(&close) {
                    text.push(close);
                    j += 2;
                    continue;
                }
                return Some((j + 1, String::from_utf8(text).ok()?));
            }
            text.push(byte);
            j += 1;
        }
    };
    while i < bytes.len() {
        let byte = bytes[i];
        match byte {
            b if b.is_ascii_whitespace() => i += 1,
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            b'\'' => {
                let (end, text) = quoted(i, b'\'', true)?;
                out.push((i, Token::Literal(text)));
                i = end;
            }
            b'"' | b'`' => {
                let (end, text) = quoted(i, byte, true)?;
                out.push((i, Token::Quoted(text)));
                i = end;
            }
            b'[' => {
                let (end, text) = quoted(i, b']', false)?;
                out.push((i, Token::Quoted(text)));
                i = end;
            }
            b if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80 => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric()
                        || bytes[i] == b'_'
                        || bytes[i] == b'$'
                        || bytes[i] >= 0x80)
                {
                    i += 1;
                }
                out.push((start, Token::Word(sql[start..i].to_owned())));
            }
            _ => {
                let ch = sql[i..].chars().next()?;
                out.push((i, Token::Punct(ch)));
                i += ch.len_utf8();
            }
        }
    }
    Some(out)
}

fn word(token: Option<&Token>, expected: &str) -> bool {
    matches!(token, Some(Token::Word(w)) if w.eq_ignore_ascii_case(expected))
}

fn flag(token: Option<&Token>) -> Option<bool> {
    match token {
        Some(Token::Word(w)) if w.eq_ignore_ascii_case("on") || w.eq_ignore_ascii_case("true") => {
            Some(true)
        }
        Some(Token::Word(w))
            if w.eq_ignore_ascii_case("off") || w.eq_ignore_ascii_case("false") =>
        {
            Some(false)
        }
        _ => None,
    }
}

/// Where the statement after a `WITH` clause starts. SQLite has parsed the
/// clause, so that is the first word after one of its outer parentheses that
/// is not the `AS` of a column list.
fn after_with(tokens: &[&Token]) -> Option<usize> {
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Token::Punct('(') => depth += 1,
            Token::Punct(')') => {
                depth = depth.checked_sub(1)?;
                let next = tokens.get(index + 1).copied();
                if depth == 0 && matches!(next, Some(Token::Word(_))) && !word(next, "as") {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn classify(tokens: &[Token]) -> Option<Kind> {
    let mut body: Vec<&Token> = tokens.iter().collect();
    if body.last() == Some(&&Token::Punct(';')) {
        body.pop();
    }
    if word(body.first().copied(), "with") {
        body.drain(..after_with(&body)?);
    }
    let at = |i: usize| body.get(i).copied();
    let kind = if word(at(0), "create") {
        let mut i = 1;
        let unique = word(at(i), "unique");
        if unique {
            i += 1;
        }
        match at(i) {
            _ if word(at(i), "index") => Kind::CreateIndex,
            _ if unique => return None,
            _ if word(at(i), "table") => Kind::CreateTable,
            _ if word(at(i), "view") => Kind::CreateView,
            _ if word(at(i), "trigger") => Kind::CreateTrigger,
            _ => return None,
        }
    } else if word(at(0), "alter") && word(at(1), "table") {
        let mut i = 2;
        if at(3) == Some(&Token::Punct('.')) {
            i += 2;
        }
        let action = at(i + 1);
        if !(word(action, "add") || word(action, "rename") || word(action, "drop")) {
            return None;
        }
        Kind::AlterTable
    } else if word(at(0), "drop") {
        match at(1) {
            _ if word(at(1), "table") => Kind::DropTable,
            _ if word(at(1), "index") => Kind::DropIndex,
            _ if word(at(1), "view") => Kind::DropView,
            _ if word(at(1), "trigger") => Kind::DropTrigger,
            _ => return None,
        }
    } else if word(at(0), "insert") || word(at(0), "replace") {
        Kind::Insert
    } else if word(at(0), "update") {
        Kind::Update
    } else if word(at(0), "delete") {
        Kind::Delete
    } else if word(at(0), "pragma") && body.len() == 4 && at(2) == Some(&Token::Punct('=')) {
        let value = flag(at(3))?;
        if word(at(1), "foreign_keys") {
            Kind::ForeignKeys(value)
        } else if word(at(1), "defer_foreign_keys") {
            Kind::DeferForeignKeys(value)
        } else {
            return None;
        }
    } else {
        return None;
    };
    // TEMP objects and virtual tables never reach a target.
    let refused = ["temp", "temporary", "virtual"];
    if matches!(
        kind,
        Kind::CreateTable | Kind::CreateIndex | Kind::CreateView | Kind::CreateTrigger
    ) && body[..body.len().min(4)]
        .iter()
        .any(|token| refused.iter().any(|name| word(Some(token), name)))
    {
        return None;
    }
    Some(kind)
}

/// The last identifier of `DROP TABLE [IF EXISTS] [schema.]name`.
fn dropped_table(tokens: &[Token]) -> Option<String> {
    tokens.iter().rev().find_map(|token| match token {
        Token::Word(name) | Token::Quoted(name) => Some(name.clone()),
        _ => None,
    })
}

fn position(file: &str, offset: usize) -> Position {
    let before = &file[..offset];
    let line = before.matches('\n').count() + 1;
    let column = offset - before.rfind('\n').map_or(0, |i| i + 1) + 1;
    Position { line, column }
}

fn refusal(reason: Reason, position: Option<Position>) -> FileRefusal {
    FileRefusal { reason, position }
}

fn engine_reason(error: &rusqlite::Error) -> Reason {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::AuthorizationForStatementDenied) => Reason::Denied,
        Some(rusqlite::ErrorCode::OperationInterrupted) => Reason::Budget,
        _ => Reason::Engine,
    }
}

impl Shadow {
    pub fn empty() -> Result<Shadow, ShadowError> {
        let mut connection = Connection::open_in_memory_with_flags(
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| ShadowError::Engine)?;
        for (name, value) in [("foreign_keys", true), ("trusted_schema", false)] {
            connection
                .pragma_update(None, name, value)
                .map_err(|_| ShadowError::Engine)?;
        }
        let mode = Arc::new(Mutex::new(Mode::default()));
        let hook = Arc::clone(&mode);
        connection
            .authorizer(Some(move |context: AuthContext<'_>| {
                authorize(&hook, context)
            }))
            .map_err(|_| ShadowError::Engine)?;
        // Only the file's own statements spend the budget; returning true
        // interrupts the running statement.
        let progress = Arc::clone(&mode);
        connection
            .progress_handler(
                CHECK_INTERVAL,
                Some(move || {
                    let mut mode = progress.lock().unwrap_or_else(PoisonError::into_inner);
                    if !mode.business {
                        return false;
                    }
                    let Some(left) = mode.budget.checked_sub(1) else {
                        return true;
                    };
                    mode.budget = left;
                    false
                }),
            )
            .map_err(|_| ShadowError::Engine)?;
        Ok(Shadow { connection, mode })
    }

    /// The ledger that `sql` creates in an empty database, as `spec` reads it
    /// there, and its objects. A table that the engine, Migra or the platform
    /// could own is refused.
    pub fn created(
        sql: &str,
        spec: &ledger::Spec,
    ) -> Result<(ledger::Observed, Vec<Entry>), ShadowError> {
        if protected_name(&spec.table, &[]) {
            return Err(ShadowError::Schema);
        }
        let shadow = Self::empty()?;
        let connection = &shadow.connection;
        connection
            .execute_batch(sql)
            .map_err(|_| ShadowError::Schema)?;
        let found = crate::execute(connection, &ledger::definition(spec))
            .map_err(|_| ShadowError::Engine)?;
        let mut observed = ledger::admit(spec, found)
            .and_then(|definition| ledger::read(spec, definition, vec![]))
            .map_err(|_| ShadowError::Schema)?;
        if spec.sequence && ledger::autoincrement(&observed.definition) {
            observed.sequence = Some(None);
        }
        let objects = shadow.snapshot(&[])?.objects;
        Ok((observed, objects))
    }

    /// Recreate a pinned schema: tables, indexes, views and triggers, each
    /// kind by name. Engine-made indexes come back with their tables.
    pub fn load(&mut self, objects: &[Entry]) -> Result<(), ShadowError> {
        let order = |kind: &str| match kind {
            "table" => Some(0),
            "index" => Some(1),
            "view" => Some(2),
            "trigger" => Some(3),
            _ => None,
        };
        let mut objects: Vec<_> = objects
            .iter()
            .filter_map(|entry| {
                Some((
                    order(&entry.kind)?,
                    entry.name.as_str(),
                    entry.sql.as_ref()?,
                ))
            })
            .collect();
        objects.sort();
        let transaction = self
            .connection
            .unchecked_transaction()
            .map_err(|_| ShadowError::Engine)?;
        for (_, _, sql) in objects {
            transaction
                .execute_batch(sql)
                .map_err(|_| ShadowError::Schema)?;
        }
        transaction.commit().map_err(|_| ShadowError::Engine)
    }

    /// The business schema now, without the protected ledgers.
    pub fn snapshot(&self, protected: &[String]) -> Result<Catalog, ShadowError> {
        let query = |batch: Vec<Statement>| {
            crate::execute(&self.connection, &batch).map_err(|_| ShadowError::Engine)
        };
        let first = query(vec![catalog::objects()])?
            .pop()
            .ok_or(ShadowError::Engine)?;
        let (entries, batch) = catalog::details(first, false).map_err(|_| ShadowError::Schema)?;
        let second = query(batch)?;
        Ok(catalog::assemble(entries, second, false)
            .map_err(|_| ShadowError::Schema)?
            .business(protected))
    }

    fn business(&self, on: bool) {
        self.mode
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .business = on;
    }

    fn tables(&self) -> Result<Vec<String>, ShadowError> {
        let mut statement = self
            .connection
            .prepare("SELECT name FROM main.sqlite_schema WHERE type = 'table'")
            .map_err(|_| ShadowError::Engine)?;
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .and_then(Iterator::collect)
            .map_err(|_| ShadowError::Engine)
    }

    fn cascades(
        &self,
        parent: &str,
        existing: &[String],
        position: Position,
    ) -> Result<Vec<CascadePair>, ShadowError> {
        let mut pairs = vec![];
        for child in self.tables()? {
            if child.eq_ignore_ascii_case(parent)
                || !existing
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case(&child))
            {
                continue;
            }
            let mut statement = self
                .connection
                .prepare(
                    "SELECT k.id, k.\"table\", k.on_delete, k.\"from\", c.dflt_value \
                     FROM pragma_foreign_key_list(?1, 'main') AS k \
                     LEFT JOIN pragma_table_info(?1, 'main') AS c ON c.name = k.\"from\" \
                     ORDER BY k.id, k.seq",
                )
                .map_err(|_| ShadowError::Engine)?;
            let rows = statement
                .query_map([&child], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                    ))
                })
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|_| ShadowError::Engine)?;
            // One entry per foreign key id: target, action and its columns.
            type Key = (i64, String, String, Vec<(String, Option<String>)>);
            let mut keys: Vec<Key> = vec![];
            for (id, target, action, column, default) in rows {
                match keys.last_mut() {
                    Some(key) if key.0 == id => key.3.push((column, default)),
                    _ => keys.push((id, target, action, vec![(column, default)])),
                }
            }
            for (_, target, action, columns) in keys {
                let action = match action.to_ascii_uppercase().as_str() {
                    "CASCADE" => Action::Cascade,
                    "SET NULL" => Action::SetNull,
                    "SET DEFAULT" => Action::SetDefault,
                    _ => continue,
                };
                if target.eq_ignore_ascii_case(parent) {
                    pairs.push(CascadePair {
                        parent: parent.to_owned(),
                        child: child.clone(),
                        action,
                        position,
                        columns,
                    });
                }
            }
        }
        Ok(pairs)
    }

    /// Each table's definition, keyed by its ASCII lower-case name.
    fn definitions(&self) -> Result<BTreeMap<String, (String, Option<String>)>, ShadowError> {
        let mut statement = self
            .connection
            .prepare("SELECT name, sql FROM main.sqlite_schema WHERE type = 'table'")
            .map_err(|_| ShadowError::Engine)?;
        statement
            .query_map([], |row| {
                let name = row.get::<_, String>(0)?;
                Ok((name.to_ascii_lowercase(), (name, row.get(1)?)))
            })
            .and_then(Iterator::collect)
            .map_err(|_| ShadowError::Engine)
    }

    /// The tables a foreign key check reads after the statements so far, as
    /// [`FileReport::checked`] describes, in name order. `start` holds the
    /// definitions before the file.
    fn checked(
        &self,
        start: &BTreeMap<String, (String, Option<String>)>,
    ) -> Result<Vec<String>, ShadowError> {
        let current = self.definitions()?;
        let mut written = self
            .mode
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .written
            .clone();
        for (key, (_, sql)) in &current {
            if start.get(key).map(|(_, before)| before) != Some(sql) {
                written.insert(key.clone());
            }
        }
        written.extend(
            start
                .keys()
                .filter(|key| !current.contains_key(*key))
                .cloned(),
        );
        // (child, parent, whether an action of the key changes child rows)
        let mut keys = vec![];
        for (key, (name, _)) in &current {
            if key.starts_with("sqlite_") {
                continue;
            }
            let mut statement = self
                .connection
                .prepare(
                    "SELECT DISTINCT \"table\", on_update, on_delete \
                     FROM pragma_foreign_key_list(?1, 'main')",
                )
                .map_err(|_| ShadowError::Engine)?;
            let rows = statement
                .query_map([name], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                .map_err(|_| ShadowError::Engine)?;
            for (parent, on_update, on_delete) in rows {
                let acts = [on_update, on_delete].iter().any(|action| {
                    ["CASCADE", "SET NULL", "SET DEFAULT"]
                        .iter()
                        .any(|name| action.eq_ignore_ascii_case(name))
                });
                keys.push((key.clone(), parent.to_ascii_lowercase(), acts));
            }
        }
        while let Some(child) = keys
            .iter()
            .find(|(child, parent, acts)| {
                *acts && written.contains(parent) && !written.contains(child)
            })
            .map(|(child, _, _)| child.clone())
        {
            written.insert(child);
        }
        Ok(current
            .iter()
            .filter(|(key, _)| {
                keys.iter().any(|(child, parent, _)| {
                    child == *key && (written.contains(child) || written.contains(parent))
                })
            })
            .map(|(_, (name, _))| name.clone())
            .collect())
    }

    /// Run one statement of a file. The shadow has the schema but none of the
    /// target's rows, so a constraint that fails here may hold there. A
    /// statement that writes rows is undone again, and the batch on the
    /// target decides its constraints.
    fn execute(&self, mut statement: rusqlite::Statement<'_>, kind: Kind) -> Result<(), Reason> {
        let rows = matches!(kind, Kind::Insert | Kind::Update | Kind::Delete);
        let control = |sql| {
            self.connection
                .execute_batch(sql)
                .map_err(|_| Reason::Engine)
        };
        if rows {
            control("SAVEPOINT rows")?;
        }
        self.business(true);
        let executed = statement.execute([]);
        self.business(false);
        drop(statement);
        // `OR ROLLBACK` ends the whole transaction and the savepoint with it.
        let undone = rows && !self.connection.is_autocommit();
        if undone {
            control("ROLLBACK TO rows; RELEASE rows")?;
        }
        match executed {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::ExecuteReturnedResults) => Err(Reason::Rows),
            Err(error)
                if undone
                    && error.sqlite_error_code()
                        == Some(rusqlite::ErrorCode::ConstraintViolation) =>
            {
                Ok(())
            }
            Err(error) => Err(engine_reason(&error)),
        }
    }

    /// Replay one file in its own transaction. `protected` names the ledgers
    /// the file must not touch; they also leave the returned schemas.
    pub fn apply(&mut self, file: &[u8], protected: &[String]) -> Result<FileReport, FileRefusal> {
        let text = std::str::from_utf8(file).map_err(|_| refusal(Reason::Encoding, None))?;
        if text.contains('\0') {
            return Err(refusal(Reason::Nul, None));
        }
        {
            let mut mode = self.mode.lock().unwrap_or_else(PoisonError::into_inner);
            mode.protected = protected.to_vec();
            mode.budget = FILE_BUDGET;
        }
        let engine = |_| refusal(Reason::Engine, None);
        self.business(false);
        self.connection.execute_batch("BEGIN").map_err(engine)?;
        let result = self.replay(text, protected);
        self.business(false);
        match result {
            Ok(report) => match self.connection.execute_batch("COMMIT") {
                Ok(()) => Ok(report),
                Err(error) => {
                    let _ = self.connection.execute_batch("ROLLBACK");
                    Err(refusal(engine_reason(&error), None))
                }
            },
            Err(error) => {
                // An interrupt or a full database already rolled back the
                // transaction.
                if !self.connection.is_autocommit() {
                    self.connection.execute_batch("ROLLBACK").map_err(engine)?;
                }
                Err(error)
            }
        }
    }

    fn replay(&self, text: &str, protected: &[String]) -> Result<FileReport, FileRefusal> {
        let schema = |error: ShadowError| {
            refusal(
                match error {
                    ShadowError::Engine => Reason::Engine,
                    ShadowError::Schema => Reason::Schema,
                },
                None,
            )
        };
        let before = self.snapshot(protected).map_err(schema)?;
        let existing = self.tables().map_err(schema)?;
        let definitions = self.definitions().map_err(schema)?;
        self.mode
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .written
            .clear();
        let mut statements = vec![];
        let mut cascades = vec![];
        let mut cursor = 0;
        let mut batch = Batch::new(&self.connection, text);
        loop {
            // Trivia between statements; its first token marks a failure.
            let next = tokens(&text[cursor..])
                .and_then(|tokens| tokens.first().map(|(offset, _)| cursor + offset));
            let here = next.map(|offset| position(text, offset));
            self.business(true);
            let prepared = batch.next();
            self.business(false);
            let statement = match prepared {
                Ok(Some(statement)) => statement,
                Ok(None) => break,
                Err(error) => return Err(refusal(engine_reason(&error), here)),
            };
            if statement.parameter_count() > 0 {
                return Err(refusal(Reason::Parameter, here));
            }
            let span = statement
                .expanded_sql()
                .ok_or_else(|| refusal(Reason::Span, here))?;
            // Empty statements (`;;`) are skipped by the engine.
            let offset = text[cursor..]
                .find(span.as_str())
                .filter(|&skip| {
                    tokens(&text[cursor..cursor + skip]).is_some_and(|tokens| {
                        tokens.iter().all(|(_, token)| *token == Token::Punct(';'))
                    })
                })
                .ok_or_else(|| refusal(Reason::Span, here))?;
            let start = cursor + offset;
            let end = start + span.len();
            cursor = end;
            // The engine folds an empty statement (`;;`) into the next span.
            let parsed: Vec<_> = tokens(&text[start..end])
                .ok_or_else(|| refusal(Reason::Span, here))?
                .into_iter()
                .skip_while(|(_, token)| *token == Token::Punct(';'))
                .collect();
            let at = parsed
                .first()
                .map(|(first, _)| position(text, start + first))
                .ok_or_else(|| refusal(Reason::Span, here))?;
            let fail = |reason| refusal(reason, Some(at));
            let parsed: Vec<Token> = parsed.into_iter().map(|(_, token)| token).collect();
            let kind = classify(&parsed).ok_or_else(|| fail(Reason::Kind))?;
            // A trigger or view body is authorized only when it runs, after
            // the file, so a string there that SQLite could read as a name is
            // checked too. Elsewhere the authorizer sees the real name.
            let deferred = matches!(kind, Kind::CreateTrigger | Kind::CreateView);
            if parsed.iter().any(|token| match token {
                Token::Word(name) | Token::Quoted(name) => protected_name(name, protected),
                Token::Literal(text) => deferred && protected_name(text, protected),
                Token::Punct(_) => false,
            }) {
                return Err(fail(Reason::Protected));
            }
            // `ALTER TABLE ... ADD COLUMN ... NOT NULL` compiles a check of
            // existing rows with a result column but returns no row; DML with
            // `RETURNING` is refused even when it would return none.
            if statement.column_count() > 0 && kind != Kind::AlterTable {
                return Err(fail(Reason::Rows));
            }
            if kind == Kind::DropTable {
                let parent = dropped_table(&parsed).ok_or_else(|| fail(Reason::Kind))?;
                cascades.extend(self.cascades(&parent, &existing, at).map_err(schema)?);
            }
            self.execute(statement, kind).map_err(fail)?;
            let mut checked = vec![];
            if kind == Kind::DeferForeignKeys(false) {
                checked = self.checked(&definitions).map_err(schema)?;
            }
            statements.push(FileStatement {
                position: at,
                kind,
                sql: text[start..end].to_owned(),
                checked,
            });
        }
        let after = self.snapshot(protected).map_err(schema)?;
        let checked = self.checked(&definitions).map_err(schema)?;
        Ok(FileReport {
            before,
            after,
            statements,
            cascades,
            checked,
        })
    }
}
