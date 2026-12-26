//! The built-in Wrangler 4.147.0 history reader for D1.
//!
//! Wrangler keeps `d1_migrations(id, name, applied_at)` (or the configured
//! `migrations_table`) and applies the files its configuration selects in
//! its own order. Migra reads the same configuration, finds the same files,
//! fixes their bytes and checks that the ledger names exactly a leading run
//! of them. An optional deploy manifest ties that run to the hashes of a
//! reviewed deployment.
use crate::history_table::{Admitted, LiveRequest};
use crate::initialization_command::Publications;
use migra_app::{
    execution::{LedgerColumn, LedgerObservationSpec, LedgerScalar, LedgerValue},
    foundation::{CallContext, PortError},
};
use migra_contracts::{
    ArtifactRef,
    cli::WranglerHistoryInput,
    external_history::{
        Checksum, ChecksumScope, Entry, EntryState, History, WRANGLER_D1, timestamp,
    },
    storage::SourcePath,
};
use migra_core::ScalarSemantics;
use migra_platform::ListedKind;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use std::{cmp::Ordering, sync::Mutex};

/// Source ID of the reader; one Wrangler ledger per plan.
pub(crate) const SOURCE_ID: &str = "wrangler";
pub(crate) const POINTER: &str = "/body/intent/wrangler";
const CONFIG: &str = "/body/intent/wrangler/config_path";
const BINDING: &str = "/body/intent/wrangler/binding";
const ENV: &str = "/body/intent/wrangler/env";
const MANIFEST: &str = "/body/intent/wrangler/applied_manifest_path";
/// Found migration files, by their index in Wrangler's order.
pub(crate) const FILES: &str = "/body/intent/wrangler/migrations";
/// Configuration files and the manifest are at most this large.
const CONFIG_LIMIT: u64 = 1 << 20;
/// At most this many migration files and entries per listed directory.
const MAX_FILES: usize = 10_000;
const MAX_LISTED: u64 = 4096;
/// `**` descends at most this deep.
const MAX_DEPTH: usize = 32;

fn at_file(index: usize) -> String {
    format!("{FILES}/{index}")
}

pub(crate) use crate::history_sqlx::Refused;

fn refused(pointer: impl Into<String>, rule: &'static str) -> Refused {
    Refused {
        pointer: pointer.into(),
        rule,
    }
}

// ---------------------------------------------------------------- config

/// Parse a Wrangler configuration by its file extension. TOML and JSON use
/// Migra's readers; JSONC is read as an AST so a repeated property is
/// refused instead of silently taking one of the values.
pub(crate) fn parse(name: &str, bytes: &[u8]) -> Result<Value, &'static str> {
    if name.ends_with(".toml") {
        migra_authoring::toml::parse(bytes, Default::default())
            .map(|parsed| parsed.value)
            .map_err(|_| "config-syntax")
    } else if name.ends_with(".jsonc") {
        jsonc(bytes)
    } else if name.ends_with(".json") {
        migra_contracts::codec::parse_json(
            bytes,
            &migra_contracts::commands::CodecLimits {
                max_bytes: migra_contracts::UInt64Decimal(CONFIG_LIMIT.to_string()),
                max_depth: 64,
                max_items: migra_contracts::UInt64Decimal("100000".into()),
            },
        )
        .map_err(|_| "config-syntax")
    } else {
        Err("config-format")
    }
}

fn jsonc(bytes: &[u8]) -> Result<Value, &'static str> {
    use jsonc_parser::{CollectOptions, ParseOptions, ast};
    let text = std::str::from_utf8(bytes).map_err(|_| "config-encoding")?;
    // Wrangler accepts comments and trailing commas; nothing looser.
    let options = ParseOptions {
        allow_comments: true,
        allow_loose_object_property_names: false,
        allow_trailing_commas: true,
        allow_missing_commas: false,
        allow_single_quoted_strings: false,
        allow_hexadecimal_numbers: false,
        allow_unary_plus_numbers: false,
        allow_bare_decimal_point_numbers: false,
        allow_non_finite_numbers: false,
        allow_extended_string_escapes: false,
    };
    let parsed = jsonc_parser::parse_to_ast(text, &CollectOptions::default(), &options)
        .map_err(|_| "config-syntax")?;
    fn convert(value: &ast::Value<'_>, depth: usize) -> Result<Value, &'static str> {
        if depth > 64 {
            return Err("config-syntax");
        }
        Ok(match value {
            ast::Value::StringLit(text) => Value::String(text.value.to_string()),
            ast::Value::NumberLit(number) => {
                serde_json::from_str(number.value).map_err(|_| "config-syntax")?
            }
            ast::Value::BooleanLit(flag) => Value::Bool(flag.value),
            ast::Value::NullKeyword(_) => Value::Null,
            ast::Value::Array(array) => Value::Array(
                array
                    .elements
                    .iter()
                    .map(|element| convert(element, depth + 1))
                    .collect::<Result<_, _>>()?,
            ),
            ast::Value::Object(object) => {
                let mut out = Map::new();
                for property in &object.properties {
                    let name = match &property.name {
                        ast::ObjectPropName::String(text) => text.value.to_string(),
                        ast::ObjectPropName::Word(_) => return Err("config-syntax"),
                    };
                    // jsonc-parser keeps repeats; Wrangler would use the last.
                    if out
                        .insert(name, convert(&property.value, depth + 1)?)
                        .is_some()
                    {
                        return Err("config-duplicate-key");
                    }
                }
                Value::Object(out)
            }
        })
    }
    convert(parsed.value.as_ref().ok_or("config-syntax")?, 0)
}

/// What one Wrangler binding selects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Selected {
    /// From the environment, else the root; `None` defers to the registration.
    pub account_id: Option<String>,
    pub database_id: String,
    /// The migrations directory inside the project root.
    pub dir: SourcePath,
    pub table: String,
    /// The file pattern relative to the migrations directory.
    pub pattern: String,
}

/// Resolve `relative` against `base`; absolute paths, backslashes and paths
/// leaving the project root are refused.
fn join(base: &SourcePath, relative: &str) -> Option<SourcePath> {
    if relative.is_empty()
        || relative.starts_with('/')
        || relative.contains('\\')
        || relative.as_bytes().get(1) == Some(&b':')
    {
        return None;
    }
    let mut segments = base.segments.clone();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            part => segments.push(part.into()),
        }
    }
    Some(SourcePath { segments })
}

/// Node's `path.posix.normalize` without the trailing `/`, as Wrangler's
/// `normalizeRelativePath` applies it to `migrations_dir` and the pattern.
fn posix_normalize(text: &str) -> String {
    let absolute = text.starts_with('/');
    let mut parts: Vec<&str> = vec![];
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            ".." if absolute => {}
            part => parts.push(part),
        }
    }
    let joined = parts.join("/");
    match (absolute, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".into(),
        (false, false) => joined,
    }
}

/// Select one D1 binding: the environment's `d1_databases` when `env` is
/// given (Wrangler does not inherit them), else the root's.
pub(crate) fn select(
    config: &Value,
    config_dir: &SourcePath,
    binding: &str,
    env: Option<&str>,
) -> Result<Selected, Refused> {
    let scope = match env {
        Some(name) => config
            .get("env")
            .and_then(|envs| envs.get(name))
            .filter(|scope| scope.is_object())
            .ok_or_else(|| refused(ENV, "env-missing"))?,
        None => config,
    };
    let text = |value: &Value, key: &str| -> Result<Option<String>, Refused> {
        match value.get(key) {
            None => Ok(None),
            Some(Value::String(text)) if !text.is_empty() => Ok(Some(text.clone())),
            Some(_) => Err(refused(CONFIG, "config-field")),
        }
    };
    let list = match scope.get("d1_databases") {
        Some(Value::Array(list)) => list,
        Some(_) => return Err(refused(CONFIG, "config-field")),
        None => return Err(refused(BINDING, "binding-missing")),
    };
    let mut matching = list
        .iter()
        .filter(|entry| entry.get("binding").and_then(Value::as_str) == Some(binding));
    let entry = matching
        .next()
        .ok_or_else(|| refused(BINDING, "binding-missing"))?;
    if matching.next().is_some() {
        return Err(refused(BINDING, "binding-repeated"));
    }
    let database_id = text(entry, "database_id")?.ok_or_else(|| refused(BINDING, "database-id"))?;
    let account_id = match text(scope, "account_id")? {
        Some(account) => Some(account),
        None => text(config, "account_id")?,
    };
    let written = text(entry, "migrations_dir")?;
    let dir_text = written.clone().unwrap_or_else(|| "migrations".into());
    let dir = join(config_dir, &dir_text).ok_or_else(|| refused(CONFIG, "path-escape"))?;
    let table = text(entry, "migrations_table")?.unwrap_or_else(|| "d1_migrations".into());
    let pattern = match text(entry, "migrations_pattern")? {
        None => "*.sql".into(),
        // Wrangler takes a pattern only under an explicit directory, and
        // compares both after `path.posix.normalize`.
        Some(pattern) => {
            let Some(dir) = written else {
                return Err(refused(CONFIG, "pattern-dir"));
            };
            let (dir, pattern) = (posix_normalize(&dir), posix_normalize(&pattern));
            if dir == "." {
                pattern
            } else {
                pattern
                    .strip_prefix(&format!("{dir}/"))
                    .map(str::to_owned)
                    .ok_or_else(|| refused(CONFIG, "pattern-dir"))?
            }
        }
    };
    check_pattern(&pattern).map_err(|rule| refused(CONFIG, rule))?;
    Ok(Selected {
        account_id,
        database_id,
        dir,
        table,
        pattern,
    })
}

// ---------------------------------------------------------------- files

/// Wrangler reads patterns with minimatch (`dot: false`). Migra supports
/// plain segments, `*` inside a segment and a whole-segment `**`.
fn check_pattern(pattern: &str) -> Result<(), &'static str> {
    // minimatch reads a leading `!` as negation and `#` as a comment.
    if pattern.is_empty() || pattern.starts_with(['!', '#']) {
        return Err("pattern-unsupported");
    }
    for segment in pattern.split('/') {
        if matches!(segment, "" | "." | "..") {
            return Err("pattern-path");
        }
        if segment.starts_with('.') {
            return Err("pattern-unsupported");
        }
        if segment.contains(['{', '}', '[', ']', '?', '(', ')', '\\'])
            || (segment.contains("**") && segment != "**")
        {
            return Err("pattern-unsupported");
        }
    }
    Ok(())
}

fn matcher(pattern: &str) -> Option<globset::GlobMatcher> {
    globset::GlobBuilder::new(pattern)
        .literal_separator(true)
        .backslash_escape(false)
        .build()
        .ok()
        .map(|glob| glob.compile_matcher())
}

/// One listed child; `None` names a name that is not UTF-8.
pub(crate) struct Listed {
    pub name: Option<String>,
    pub kind: ListedKind,
}

/// One migration file: its name as Wrangler records it, relative to the
/// migrations directory with `/` separators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Found {
    pub name: String,
    pub path: SourcePath,
}

/// Walk the migrations directory as Wrangler's glob would: dot entries are
/// skipped, files the pattern matches are kept, and a symbolic link the
/// pattern could reach is refused because Wrangler 4.147.0 never lists one.
pub(crate) fn walk(
    dir: &SourcePath,
    pattern: &str,
    list: &mut dyn FnMut(&SourcePath) -> Result<Vec<Listed>, Refused>,
) -> Result<Vec<Found>, Refused> {
    let matcher = matcher(pattern).ok_or_else(|| refused(CONFIG, "pattern-unsupported"))?;
    let globstar = pattern.split('/').any(|segment| segment == "**");
    let depth = if globstar {
        MAX_DEPTH
    } else {
        pattern.split('/').count()
    };
    let mut found = vec![];
    let mut pending = vec![(dir.clone(), String::new(), 1usize)];
    while let Some((path, prefix, level)) = pending.pop() {
        for entry in list(&path)? {
            let name = entry
                .name
                .ok_or_else(|| refused(FILES, "file-name-encoding"))?;
            if name.starts_with('.') {
                continue;
            }
            let relative = format!("{prefix}{name}");
            let child = SourcePath {
                segments: path.segments.iter().cloned().chain([name]).collect(),
            };
            match entry.kind {
                ListedKind::File => {
                    if matcher.is_match(&relative) {
                        found.push(Found {
                            name: relative,
                            path: child,
                        });
                        if found.len() > MAX_FILES {
                            return Err(refused(FILES, "files-limit"));
                        }
                    }
                }
                ListedKind::Directory if level < depth => {
                    pending.push((child, format!("{relative}/"), level + 1));
                }
                // Wrangler's `**` has no depth limit, so a file below this one
                // could be a migration Migra would miss.
                ListedKind::Directory if globstar => {
                    return Err(refused(FILES, "directory-depth"));
                }
                ListedKind::Directory => {}
                ListedKind::Link { .. } if level < depth || matcher.is_match(&relative) => {
                    return Err(refused(FILES, "file-link"));
                }
                ListedKind::Other if matcher.is_match(&relative) => {
                    return Err(refused(FILES, "file-kind"));
                }
                ListedKind::Link { .. } | ListedKind::Other => {}
            }
        }
    }
    order(&mut found)?;
    Ok(found)
}

#[derive(Debug, PartialEq, Eq)]
enum Segment {
    Number(u64, Vec<u16>),
    Text(Vec<u16>),
}

/// `parseInt(segment.split("_")[0], 10)`: the leading ASCII digits before
/// the first `_`. Leading white space or a sign, which `parseInt` reads
/// differently, and values from 2^53 on, which lose precision, are refused.
fn segment(text: &str) -> Result<Segment, ()> {
    let head = text.split('_').next().unwrap_or_default();
    let utf16 = text.encode_utf16().collect();
    if head.chars().next().is_some_and(|first| {
        first.is_whitespace() || first == '\u{feff}' || first == '+' || first == '-'
    }) {
        return Err(());
    }
    let digits: String = head.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return Ok(Segment::Text(utf16));
    }
    let digits = digits.trim_start_matches('0');
    let value = if digits.is_empty() {
        0
    } else if digits.len() > 16 {
        return Err(());
    } else {
        digits.parse::<u64>().map_err(|_| ())?
    };
    if value >= 1 << 53 {
        return Err(());
    }
    Ok(Segment::Number(value, utf16))
}

fn compare(a: &[Segment], b: &[Segment]) -> Ordering {
    for (a, b) in a.iter().zip(b) {
        let order = match (a, b) {
            (Segment::Number(x, xs), Segment::Number(y, ys)) => x.cmp(y).then_with(|| xs.cmp(ys)),
            (Segment::Number(..), Segment::Text(_)) => Ordering::Less,
            (Segment::Text(_), Segment::Number(..)) => Ordering::Greater,
            (Segment::Text(xs), Segment::Text(ys)) => xs.cmp(ys),
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}

/// Wrangler 4.147.0's order: segment by segment, numeric prefixes first and
/// by value, ties and non-numeric segments by UTF-16 code units, then the
/// shorter path.
fn order(found: &mut Vec<Found>) -> Result<(), Refused> {
    let mut keyed = found
        .drain(..)
        .map(|file| {
            let key = file
                .name
                .split('/')
                .map(segment)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|()| refused(FILES, "file-order"))?;
            Ok((key, file))
        })
        .collect::<Result<Vec<_>, Refused>>()?;
    keyed.sort_by(|(a, _), (b, _)| compare(a, b));
    found.extend(keyed.into_iter().map(|(_, file)| file));
    Ok(())
}

/// List the migrations directory inside the project root and find its files.
pub(crate) fn discover(
    base: &str,
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    selected: &Selected,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<Found>, PortError> {
    let mut context = crate::local_initialization::native(call);
    context.max_write_bytes = 0;
    context.max_entries = MAX_LISTED;
    let mut list = |path: &SourcePath| -> Result<Vec<Listed>, Refused> {
        let relative = native(path);
        let listed =
            roots
                .source()
                .list(&relative, &context)
                .map_err(|cause| match cause.code {
                    migra_platform::PlatformErrorCode::Missing => {
                        refused(CONFIG, "directory-missing")
                    }
                    migra_platform::PlatformErrorCode::BudgetExceeded => {
                        refused(FILES, "directory-limit")
                    }
                    _ => refused(FILES, "directory-read"),
                })?;
        Ok(listed
            .into_iter()
            .map(|entry| Listed {
                name: match entry.name {
                    migra_platform::NativePath::Unix { bytes } => String::from_utf8(bytes).ok(),
                    migra_platform::NativePath::Windows { utf16 } => {
                        String::from_utf16(&utf16).ok()
                    }
                },
                kind: entry.kind,
            })
            .collect())
    };
    walk(&selected.dir, &selected.pattern, &mut list).map_err(|refused| {
        publications.history_input(&rebase(base, &refused.pointer), refused.rule)
    })
}

/// The schema snapshot `migra inspect` keeps for a Wrangler deployment: the
/// files read now, the live ledger and the observed business schema. The
/// ledger must name a leading run of the files; that run is kept.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inspected(
    base: &str,
    resolved: &Resolved<'_>,
    files: &[Vec<u8>],
    ledger: &migra_sqlite_schema::ledger::Observed,
    catalog: &migra_sqlite_schema::catalog::Catalog,
    physical_target_id: &str,
    scope_id: &str,
    publications: &Publications,
) -> Result<Value, PortError> {
    let invalid = |refused: Refused| {
        publications.history_input(&rebase(base, &refused.pointer), refused.rule)
    };
    let hashed = resolved
        .found
        .iter()
        .zip(files)
        .enumerate()
        .map(|(index, (file, bytes))| {
            std::str::from_utf8(bytes).map_err(|_| refused(at_file(index), "file-encoding"))?;
            Ok(Hashed {
                name: file.name.clone(),
                sha256: sha256(bytes),
            })
        })
        .collect::<Result<Vec<_>, Refused>>()
        .map_err(invalid)?;
    let table = &ledger.definition.table;
    let attached: Vec<_> = catalog
        .objects
        .iter()
        .filter(|entry| entry.table.eq_ignore_ascii_case(table))
        .collect();
    shape(&ledger.definition, &attached)
        .map_err(|rule| publications.history_input(&rebase(base, BINDING), rule))?;
    let rows: Vec<Vec<LedgerValue>> = ledger
        .rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|cell| {
                    use migra_sqlite_schema::ledger::Cell;
                    match cell {
                        Cell::Null => LedgerValue::Null,
                        Cell::Integer(value) => LedgerValue::Integer(value.clone()),
                        Cell::Text(value) => LedgerValue::Text(value.clone()),
                        Cell::Blob(value) => LedgerValue::Blob(value.clone()),
                    }
                })
                .collect()
        })
        .collect();
    normalize(&rows, &hashed).map_err(invalid)?;
    Ok(snapshot_value(&Snapshot {
        physical_target_id: physical_target_id.into(),
        scope_id: scope_id.into(),
        table: table.clone(),
        applied: hashed[..rows.len()].to_vec(),
        catalog: catalog.business(std::slice::from_ref(table)),
    }))
}

/// Where a found file is named under `base`.
pub(crate) fn file_at(base: &str, index: usize) -> String {
    rebase(base, &at_file(index))
}

fn native(path: &SourcePath) -> migra_platform::RelativePath {
    migra_platform::RelativePath {
        segments: path
            .segments
            .iter()
            .map(|segment| migra_platform::paths::native_path(segment.as_ref()))
            .collect(),
    }
}

/// Read the configuration (or the manifest) before capture, to know which
/// files to capture. Capture then fixes the bytes the plan uses, and the
/// two reads must agree.
pub(crate) fn read_input(
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    path: &SourcePath,
    pointer: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<u8>, PortError> {
    read_present(roots, path, pointer, call, publications)?
        .ok_or_else(|| publications.history_input(pointer, "file-missing"))
}

/// [`read_input`] for a file that may be missing.
pub(crate) fn read_present(
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    path: &SourcePath,
    pointer: &str,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Vec<u8>>, PortError> {
    read_up_to(roots, path, pointer, CONFIG_LIMIT, call, publications)
}

pub(crate) fn read_up_to(
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    path: &SourcePath,
    pointer: &str,
    limit: u64,
    call: &CallContext,
    publications: &Publications,
) -> Result<Option<Vec<u8>>, PortError> {
    use migra_platform::PlatformErrorCode::{BudgetExceeded, Missing};
    let fail = |cause: migra_platform::PlatformError| {
        publications.history_input(
            pointer,
            match cause.code {
                Missing => "file-missing",
                BudgetExceeded => "file-limit",
                _ => "file-read",
            },
        )
    };
    let mut context = crate::local_initialization::native(call);
    context.max_write_bytes = 0;
    context.max_read_bytes = limit;
    let read = roots.source().read(native(path), limit, context);
    let file = match read {
        Err(cause) if cause.code == Missing => return Ok(None),
        read => read.map_err(fail)?,
    };
    let mut bytes = Vec::new();
    loop {
        let chunk = file
            .read_chunk(migra_platform::NativeReadRange {
                offset: bytes.len() as u64,
                max_bytes: 65_536,
            })
            .map_err(fail)?;
        if chunk.offset != bytes.len() as u64 || (chunk.bytes.is_empty() && !chunk.end) {
            return Err(publications.history_input(pointer, "file-read"));
        }
        bytes.extend_from_slice(&chunk.bytes);
        if chunk.end {
            break;
        }
        if bytes.len() as u64 > limit {
            return Err(publications.history_input(pointer, "file-limit"));
        }
    }
    Ok(Some(bytes))
}

/// What a Wrangler plan captures: the configuration, the optional manifest
/// and every found file, in that order.
pub(crate) fn requests(
    config: &SourcePath,
    manifest: Option<&SourcePath>,
    found: &[Found],
) -> Vec<crate::history_input::FileRequest> {
    let file = |pointer: String, path: &SourcePath| crate::history_input::FileRequest {
        pointer,
        path: path.clone(),
    };
    [file(CONFIG.into(), config)]
        .into_iter()
        .chain(manifest.map(|path| file(MANIFEST.into(), path)))
        .chain(
            found
                .iter()
                .enumerate()
                .map(|(index, found)| file(at_file(index), &found.path)),
        )
        .collect()
}

/// A captured file: its name and SHA-256 in lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hashed {
    pub name: String,
    pub sha256: String,
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn captured<'a>(
    captured: &'a [crate::history_input::Captured<Vec<u8>>],
    pointer: &str,
) -> Result<&'a crate::history_input::Captured<Vec<u8>>, Refused> {
    captured
        .iter()
        .find(|captured| captured.pointer == pointer)
        .ok_or_else(|| refused(pointer, "file-missing"))
}

/// Hash the captured files. Wrangler sends them as UTF-8 text, so other
/// bytes are refused; the hash covers the bytes as captured.
pub(crate) fn hashed(
    found: &[Found],
    files: &[crate::history_input::Captured<Vec<u8>>],
) -> Result<Vec<Hashed>, Refused> {
    found
        .iter()
        .enumerate()
        .map(|(index, file)| {
            let bytes = &captured(files, &at_file(index))?.document;
            std::str::from_utf8(bytes).map_err(|_| refused(at_file(index), "file-encoding"))?;
            Ok(Hashed {
                name: file.name.clone(),
                sha256: sha256(bytes),
            })
        })
        .collect()
}

// ---------------------------------------------------------------- ledger

/// The ledger columns Wrangler 4.147.0 creates, keyed by `id`.
pub(crate) fn spec(table: &str) -> LedgerObservationSpec {
    let column = |name: &str, scalar| LedgerColumn {
        name: name.into(),
        scalar,
    };
    LedgerObservationSpec {
        source_id: migra_core::StandardScalars
            .name(SOURCE_ID.into())
            .expect("fixed source name"),
        schema: None,
        table: table.into(),
        columns: vec![
            column("id", LedgerScalar::Integer),
            column("name", LedgerScalar::Text),
            column("applied_at", LedgerScalar::Text),
        ],
        key: vec!["id".into()],
    }
}

const COLUMNS: [&str; 3] = [
    "ID INTEGER PRIMARY KEY AUTOINCREMENT",
    "NAME TEXT UNIQUE",
    "APPLIED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL",
];

/// What Wrangler 4.147.0 runs before the first file of a database.
fn create(table: &str) -> String {
    let table = table.replace('"', "\"\"");
    format!(
        "CREATE TABLE IF NOT EXISTS \"{table}\"(\n\t\tid         INTEGER PRIMARY KEY AUTOINCREMENT,\n\t\tname       TEXT UNIQUE,\n\t\tapplied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL\n)"
    )
}

/// Wrangler's ledger has exactly its three columns, as an ordinary rowid
/// table, with no trigger and no index beyond the one `UNIQUE` makes.
pub(crate) fn shape(
    definition: &migra_sqlite_schema::ledger::Definition,
    objects: &[&migra_sqlite_schema::catalog::Entry],
) -> Result<(), &'static str> {
    if objects.iter().any(|entry| entry.kind == "trigger") {
        return Err("ledger-trigger");
    }
    if definition.strict
        || definition.without_rowid
        || objects
            .iter()
            .any(|entry| !matches!(entry.kind.as_str(), "table") && entry.sql.is_some())
    {
        return Err("ledger-shape");
    }
    let sql = &definition.sql;
    let (Some(open), Some(close)) = (sql.find('('), sql.rfind(')')) else {
        return Err("ledger-shape");
    };
    if !sql[close + 1..]
        .trim()
        .trim_end_matches(';')
        .trim()
        .is_empty()
    {
        return Err("ledger-shape");
    }
    let columns: Vec<String> = sql[open + 1..close]
        .split(',')
        .map(|column| {
            column
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_uppercase()
        })
        .collect();
    if columns != COLUMNS {
        return Err("ledger-shape");
    }
    Ok(())
}

/// `applied_at` as Wrangler's `CURRENT_TIMESTAMP` writes it, in UTC.
fn applied_at(value: &LedgerValue) -> Option<String> {
    let LedgerValue::Text(text) = value else {
        return None;
    };
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 19
        && bytes[10] == b' '
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 4 | 7 | 10 | 13 | 16) || b.is_ascii_digit());
    let value = format!("{}T{}Z", text.get(..10)?, text.get(11..)?);
    (shaped && timestamp(&value)).then_some(value)
}

/// Turn ledger rows (in `id` order) into applied entries and the remaining
/// files into pending ones. The ledger must name exactly the first files.
pub(crate) fn normalize(rows: &[Vec<LedgerValue>], files: &[Hashed]) -> Result<History, Refused> {
    let row_at = |at: usize| format!("{POINTER}/rows/{at}");
    let checksum = |file: &Hashed| Checksum {
        algorithm: "sha256".into(),
        scope: ChecksumScope::FileBytes,
        value: file.sha256.clone(),
    };
    let mut entries = Vec::with_capacity(files.len().max(rows.len()));
    for (at, row) in rows.iter().enumerate() {
        let [id, name, applied] = row.as_slice() else {
            return Err(refused(row_at(at), "row-shape"));
        };
        let id = match id {
            LedgerValue::Integer(id) if id.parse::<i64>().is_ok_and(|id| id > 0) => id.clone(),
            _ => return Err(refused(row_at(at), "row-id")),
        };
        let LedgerValue::Text(name) = name else {
            return Err(refused(row_at(at), "row-name"));
        };
        let recorded_at =
            applied_at(applied).ok_or_else(|| refused(row_at(at), "row-applied-at"))?;
        if rows[..at]
            .iter()
            .any(|earlier| earlier.get(1) == Some(&LedgerValue::Text(name.clone())))
        {
            return Err(refused(row_at(at), "row-name-repeated"));
        }
        let file = match files.get(at) {
            Some(file) if &file.name == name => file,
            // A name the files no longer have, or one out of their order.
            _ if !files.iter().any(|file| &file.name == name) => {
                return Err(refused(row_at(at), "file-missing"));
            }
            _ => return Err(refused(row_at(at), "file-order")),
        };
        entries.push(Entry {
            record_key: vec![name.clone()],
            revision: vec![name.clone()],
            state: EntryState::Applied,
            parents: None,
            ordinal: Some(id),
            recorded_at: Some(recorded_at),
            source_status: None,
            checksum: Some(checksum(file)),
        });
    }
    entries.extend(files.iter().skip(rows.len()).map(|file| Entry {
        record_key: vec![file.name.clone()],
        revision: vec![file.name.clone()],
        state: EntryState::Pending,
        parents: None,
        ordinal: None,
        recorded_at: None,
        source_status: None,
        checksum: Some(checksum(file)),
    }));
    Ok(History::Entries { entries })
}

// ---------------------------------------------------------------- manifest

/// One deployed migration in a deploy manifest.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Deployed {
    pub name: String,
    pub sha256: String,
}

/// The deploy manifest a reviewed deployment of the Wrangler files left.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeployManifest {
    pub format_revision: u32,
    pub account_id: String,
    pub database_id: String,
    /// The Git commit the files were deployed from.
    pub source_revision: String,
    pub applied_migrations: Vec<Deployed>,
    #[serde(default)]
    pub schema_ref: Option<ArtifactRef>,
}

fn lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn manifest(bytes: &[u8]) -> Result<DeployManifest, Refused> {
    let value = migra_contracts::codec::parse_json(
        bytes,
        &migra_contracts::commands::CodecLimits {
            max_bytes: migra_contracts::UInt64Decimal(CONFIG_LIMIT.to_string()),
            max_depth: 16,
            max_items: migra_contracts::UInt64Decimal("100000".into()),
        },
    )
    .map_err(|_| refused(MANIFEST, "json"))?;
    let manifest: DeployManifest =
        serde_json::from_value(value).map_err(|_| refused(MANIFEST, "document"))?;
    if manifest.format_revision != 1 {
        return Err(refused(MANIFEST, "manifest-revision"));
    }
    if !lower_hex(&manifest.source_revision, 40) {
        return Err(refused(MANIFEST, "manifest-source-revision"));
    }
    if let Some(at) = manifest
        .applied_migrations
        .iter()
        .position(|deployed| !lower_hex(&deployed.sha256, 64))
    {
        return Err(refused(
            format!("{MANIFEST}/applied_migrations/{at}"),
            "manifest-sha256",
        ));
    }
    Ok(manifest)
}

/// A manifest must describe this database and the whole applied run: the
/// ledger's names and the current bytes of their files.
pub(crate) fn approve(
    manifest: &DeployManifest,
    account_id: &str,
    database_id: &str,
    applied: &[Hashed],
) -> Result<(), Refused> {
    if manifest.account_id != account_id {
        return Err(refused(MANIFEST, "manifest-account"));
    }
    if manifest.database_id != database_id {
        return Err(refused(MANIFEST, "manifest-database"));
    }
    if manifest.applied_migrations.len() != applied.len() {
        return Err(refused(MANIFEST, "manifest-applied"));
    }
    for (at, (deployed, file)) in manifest.applied_migrations.iter().zip(applied).enumerate() {
        if deployed.name != file.name {
            return Err(refused(
                format!("{MANIFEST}/applied_migrations/{at}"),
                "manifest-name",
            ));
        }
        if deployed.sha256 != file.sha256 {
            return Err(refused(at_file(at), "file-changed"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- plan

/// The ledger as the live read saw it, kept for the binding evidence.
#[derive(Default)]
pub(crate) struct Observed {
    /// Applied files, in order.
    pub applied: usize,
    /// `sqlite_sequence.seq` for the ledger: `None` when it has no row.
    pub sequence: Option<String>,
    /// The database is empty, and the adoption creates the ledger.
    pub creates: bool,
}

/// Everything a Wrangler plan resolved before the live read.
pub(crate) struct Resolved<'a> {
    pub input: &'a WranglerHistoryInput,
    pub config: SourcePath,
    pub manifest_path: Option<SourcePath>,
    pub selected: Selected,
    pub found: Vec<Found>,
    /// The bytes read before capture; capture must agree.
    pub config_bytes: Vec<u8>,
}

/// The registered D1 database a binding must name.
pub(crate) struct Registered {
    pub account_id: String,
    pub database_id: String,
}

/// Parse and select the configuration and find the files, before capture.
pub(crate) fn resolve<'a>(
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    input: &'a WranglerHistoryInput,
    registered: &Registered,
    call: &CallContext,
    publications: &Publications,
) -> Result<Resolved<'a>, PortError> {
    resolve_at(POINTER, roots, input, registered, call, publications)
}

/// A position under [`POINTER`] moved under `base`, where another command
/// takes the same Wrangler input.
pub(crate) fn rebase(base: &str, pointer: &str) -> String {
    match pointer.strip_prefix(POINTER) {
        Some(rest) => format!("{base}{rest}"),
        None => pointer.into(),
    }
}

/// [`resolve`] for an input at `base`.
pub(crate) fn resolve_at<'a>(
    base: &str,
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    input: &'a WranglerHistoryInput,
    registered: &Registered,
    call: &CallContext,
    publications: &Publications,
) -> Result<Resolved<'a>, PortError> {
    let invalid = |pointer: &str, rule| publications.history_input(&rebase(base, pointer), rule);
    let path = |value: &migra_contracts::cli::PathInput, pointer: &str| {
        crate::drafts::path(&value.0)
            .filter(|path| !path.segments.is_empty())
            .ok_or_else(|| invalid(pointer, "path"))
    };
    let config = path(&input.config_path, CONFIG)?;
    let manifest_path = input
        .applied_manifest_path
        .as_ref()
        .map(|value| path(value, MANIFEST))
        .transpose()?;
    let config_bytes = read_input(roots, &config, &rebase(base, CONFIG), call, publications)?;
    let name = config
        .segments
        .last()
        .map(AsRef::as_ref)
        .unwrap_or_default();
    let value = parse(name, &config_bytes).map_err(|rule| invalid(CONFIG, rule))?;
    let dir = SourcePath {
        segments: config.segments[..config.segments.len() - 1].to_vec(),
    };
    let selected = select(&value, &dir, &input.binding, input.env.as_deref())
        .map_err(|refused| invalid(&refused.pointer, refused.rule))?;
    if selected.database_id != registered.database_id {
        return Err(invalid(BINDING, "database-mismatch"));
    }
    if selected
        .account_id
        .as_ref()
        .is_some_and(|account| account != &registered.account_id)
    {
        return Err(invalid(BINDING, "account-mismatch"));
    }
    let found = discover(base, roots, &selected, call, publications)?;
    Ok(Resolved {
        input,
        config,
        manifest_path,
        selected,
        found,
        config_bytes,
    })
}

/// The captured inputs, checked: the configuration as read before capture,
/// the manifest and every file's hash.
pub(crate) struct Prepared {
    pub files: Vec<Hashed>,
    pub manifest: Option<(DeployManifest, migra_contracts::Digest)>,
    pub config_digest: migra_contracts::Digest,
}

pub(crate) fn prepare(
    resolved: &Resolved<'_>,
    captured_files: &[crate::history_input::Captured<Vec<u8>>],
    publications: &Publications,
) -> Result<Prepared, PortError> {
    let invalid = |refused: Refused| publications.history_input(&refused.pointer, refused.rule);
    let config = captured(captured_files, CONFIG).map_err(invalid)?;
    if config.document != resolved.config_bytes {
        return Err(publications.history_input(CONFIG, "file-changed"));
    }
    let manifest = match &resolved.manifest_path {
        Some(_) => {
            let bytes = captured(captured_files, MANIFEST).map_err(invalid)?;
            Some((
                manifest(&bytes.document).map_err(invalid)?,
                bytes.digest.clone(),
            ))
        }
        None => None,
    };
    Ok(Prepared {
        files: hashed(&resolved.found, captured_files).map_err(invalid)?,
        manifest,
        config_digest: config.digest.clone(),
    })
}

/// The live request of the Wrangler ledger. The admitted run and the
/// sequence are left in `observed` for the binding evidence.
pub(crate) fn request<'a>(
    resolved: &Resolved<'_>,
    prepared: &'a Prepared,
    registered: &'a Registered,
    observed: &'a Mutex<Observed>,
    publications: &'a Publications,
) -> LiveRequest<'a> {
    LiveRequest {
        pointer: POINTER.into(),
        schema: None,
        schema_pointer: POINTER.into(),
        spec: spec(&resolved.selected.table),
        source_type: WRANGLER_D1,
        input_digest: Some(prepared.config_digest.clone()),
        sequence: true,
        create: Some(create(&resolved.selected.table)),
        shape: Some(Box::new(move |definition, objects, sequence| {
            shape(definition, objects).map_err(|rule| publications.history_input(BINDING, rule))?;
            observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .sequence = sequence.map(str::to_owned);
            Ok(())
        })),
        admit: Box::new(move |rows| {
            if rows.len() > crate::history_table::MAX_ROWS {
                return Err(publications.history_input(POINTER, "rows-limit"));
            }
            let history = normalize(rows, &prepared.files)
                .map_err(|refused| publications.history_input(&refused.pointer, refused.rule))?;
            if let Some((manifest, _)) = &prepared.manifest {
                approve(
                    manifest,
                    &registered.account_id,
                    &registered.database_id,
                    &prepared.files[..rows.len()],
                )
                .map_err(|refused| publications.history_input(&refused.pointer, refused.rule))?;
            }
            observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .applied = rows.len();
            Ok(Admitted {
                history,
                checksum_matched: prepared.manifest.as_ref().map(|_| true),
            })
        }),
    }
}

/// Where a deploy manifest names its schema snapshot.
pub(crate) const SCHEMA_REF: &str = "/body/intent/wrangler/applied_manifest_path/schema_ref";
/// Kind of the business schema snapshot `migra inspect` keeps for a
/// Wrangler deployment.
pub(crate) const SNAPSHOT_KIND: &str = "migra.sqlite.adoption_schema";

/// The bytes of the first `applied` captured files.
pub(crate) fn applied_bytes(
    files: &[crate::history_input::Captured<Vec<u8>>],
    applied: usize,
) -> Option<Vec<&[u8]>> {
    (0..applied)
        .map(|index| {
            captured(files, &at_file(index))
                .ok()
                .map(|file| file.document.as_slice())
        })
        .collect()
}

/// A kept business schema of one Wrangler deployment: the target and scope
/// it was read from, the ledger and applied run it belongs to, and the schema.
#[derive(Debug)]
pub(crate) struct Snapshot {
    pub physical_target_id: String,
    pub scope_id: String,
    pub table: String,
    pub applied: Vec<Hashed>,
    pub catalog: migra_sqlite_schema::catalog::Catalog,
}

pub(crate) fn snapshot_value(snapshot: &Snapshot) -> Value {
    json!({
        "kind": SNAPSHOT_KIND,
        "format_revision": 1,
        "physical_target_id": snapshot.physical_target_id,
        "scope_id": snapshot.scope_id,
        "normalization_revision": migra_contracts::external_history::NORMALIZATION_REVISION,
        "source": {
            "source_id": SOURCE_ID,
            "source_type": WRANGLER_D1,
            "table": snapshot.table,
            "applied": snapshot.applied.iter()
                .map(|file| json!({"name": file.name, "sha256": file.sha256}))
                .collect::<Vec<_>>(),
        },
        "catalog": snapshot.catalog,
    })
}

pub(crate) fn snapshot(value: &Value) -> Option<Snapshot> {
    if value.get("kind")?.as_str()? != SNAPSHOT_KIND
        || value.get("format_revision")?.as_u64()? != 1
        || value.get("normalization_revision")?.as_u64()?
            != u64::from(migra_contracts::external_history::NORMALIZATION_REVISION)
        || value["source"]["source_id"].as_str()? != SOURCE_ID
    {
        return None;
    }
    let text = |value: &Value| value.as_str().map(str::to_owned);
    Some(Snapshot {
        physical_target_id: text(&value["physical_target_id"])?,
        scope_id: text(&value["scope_id"])?,
        table: text(&value["source"]["table"])?,
        applied: value["source"]["applied"]
            .as_array()?
            .iter()
            .map(|file| {
                Some(Hashed {
                    name: text(&file["name"])?,
                    sha256: text(&file["sha256"])?,
                })
            })
            .collect::<Option<_>>()?,
        catalog: serde_json::from_value(value["catalog"].clone()).ok()?,
    })
}

/// How the business schema of the applied run was established.
pub(crate) enum SchemaBasis {
    /// Replayed from the applied files on an empty shadow.
    Replayed,
    /// Loaded from the schema snapshot the deploy manifest names.
    Snapshot(ArtifactRef),
}

/// Replay the applied files on an empty SQLite shadow, protecting the
/// ledger, and return the business schema they leave.
pub(crate) fn replay(
    files: &[&[u8]],
    table: &str,
    publications: &Publications,
) -> Result<migra_sqlite_schema::catalog::Catalog, PortError> {
    replayed(files, table).map_err(|refused| match refused {
        Some(at) => publications.history_input(&at_file(at), "replay-refused"),
        None => publications.error(migra_core::ErrorCode::Internal, "adoption.wrangler-replay"),
    })
}

/// [`replay`]; a refusal names the file it stopped at.
fn replayed(
    files: &[&[u8]],
    table: &str,
) -> Result<migra_sqlite_schema::catalog::Catalog, Option<usize>> {
    use migra_adapter_sqlite::shadow::Shadow;
    let mut shadow = Shadow::empty().map_err(|_| None)?;
    let protected = vec![table.to_owned()];
    for (at, file) in files.iter().enumerate() {
        shadow.apply(file, &protected).map_err(|_| Some(at))?;
    }
    shadow.snapshot(&protected).map_err(|_| None)
}

/// Whether two business schemas are the same, ignoring what the profile
/// reports apart from the schema itself.
pub(crate) fn same_schema(
    a: &migra_sqlite_schema::catalog::Catalog,
    b: &migra_sqlite_schema::catalog::Catalog,
) -> bool {
    a.objects == b.objects
        && a.columns == b.columns
        && a.indexes == b.indexes
        && a.foreign_keys == b.foreign_keys
}

/// The binding evidence: which D1 database and ledger the Wrangler
/// configuration names, how files are found, the applied run, and whether a
/// deploy manifest approved it.
pub(crate) fn binding(
    resolved: &Resolved<'_>,
    prepared: &Prepared,
    registered: &Registered,
    observed: &Observed,
    schema: &SchemaBasis,
    files_digest: &migra_contracts::Digest,
) -> Value {
    let applied: Vec<_> = prepared.files[..observed.applied]
        .iter()
        .map(|file| json!({"name": file.name, "sha256": file.sha256}))
        .collect();
    let pending: Vec<_> = prepared.files[observed.applied..]
        .iter()
        .map(|file| json!({"name": file.name, "sha256": file.sha256}))
        .collect();
    let mut value = json!({
        "kind": "migra.wrangler_binding",
        "format_revision": 1,
        "profile": "d1-rest-v2",
        "account_id": registered.account_id,
        "database_id": registered.database_id,
        "binding": resolved.input.binding,
        "config": {"path": resolved.config.segments, "digest": prepared.config_digest},
        "migrations_dir": resolved.selected.dir.segments,
        "migrations_table": resolved.selected.table,
        "migrations_pattern": resolved.selected.pattern,
        "discovery": "wrangler-4.147.0",
        "files_digest": files_digest,
        "applied": applied,
        "pending": pending,
        // An empty run has nothing to approve.
        "approval": if prepared.manifest.is_some() || observed.applied == 0 {
            "matched"
        } else {
            "observed_only"
        },
        "schema": match schema {
            SchemaBasis::Replayed => json!({"basis": "replayed"}),
            SchemaBasis::Snapshot(reference) => json!({"basis": "snapshot", "ref": reference}),
        },
    });
    if let Some(env) = &resolved.input.env {
        value["env"] = json!(env);
    }
    // A ledger that never had a row has none, and a record cannot hold a null.
    if let Some(sequence) = &observed.sequence {
        value["sequence"] = json!(sequence);
    }
    if observed.creates {
        value["creates_table"] = json!(true);
    }
    if let Some((manifest, digest)) = &prepared.manifest {
        value["manifest"] = json!({"digest": digest, "source_revision": manifest.source_revision});
    }
    value
}

/// What `plan show` reports of a fixed binding.
pub(crate) fn view(
    reference: &ArtifactRef,
    binding: &Value,
) -> Option<migra_contracts::cli::WranglerBindingView> {
    use migra_contracts::cli::{WranglerApproval, WranglerSchemaBasis};
    if binding.get("kind")?.as_str()? != "migra.wrangler_binding" {
        return None;
    }
    let count = |key: &str| {
        binding[key]
            .as_array()
            .map(|items| migra_contracts::UInt64Decimal(items.len().to_string()))
    };
    let (schema_basis, schema_ref) = match binding["schema"]["basis"].as_str()? {
        "replayed" => (WranglerSchemaBasis::Replayed, None),
        "snapshot" => (
            WranglerSchemaBasis::Snapshot,
            Some(serde_json::from_value(binding["schema"]["ref"].clone()).ok()?),
        ),
        _ => return None,
    };
    Some(migra_contracts::cli::WranglerBindingView {
        binding_ref: reference.clone(),
        approval: match binding["approval"].as_str()? {
            "matched" => WranglerApproval::Matched,
            "observed_only" => WranglerApproval::ObservedOnly,
            _ => return None,
        },
        schema_basis,
        applied_count: count("applied")?,
        pending_count: count("pending")?,
        creates_table: binding["creates_table"] == true,
        schema_ref,
    })
}

/// A digest of the found files: names, paths and captured digests.
pub(crate) fn files_digest(
    found: &[Found],
    files: &[crate::history_input::Captured<Vec<u8>>],
) -> Option<migra_contracts::Digest> {
    let files: Vec<_> = found
        .iter()
        .enumerate()
        .map(|(index, file)| {
            captured(files, &at_file(index)).ok().map(|captured| {
                json!({"name": file.name, "path": file.path.segments, "digest": captured.digest})
            })
        })
        .collect::<Option<_>>()?;
    migra_contracts::codec::canonical_json(
        "migra/adoption-wrangler-files/1/jcs-rfc8785-v1",
        &Value::Array(files),
    )
    .ok()
    .map(|document| document.digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use LedgerValue as V;

    fn path(text: &str) -> SourcePath {
        SourcePath {
            segments: text
                .split('/')
                .filter(|s| !s.is_empty())
                .map(Into::into)
                .collect(),
        }
    }

    fn config(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn jsonc_refuses_repeated_properties_and_loose_syntax() {
        let ok = parse(
            "wrangler.jsonc",
            b"{\n // comment\n \"d1_databases\": [{\"binding\": \"DB\",},],\n}",
        )
        .unwrap();
        assert_eq!(ok["d1_databases"][0]["binding"], "DB");
        for (text, rule) in [
            (r#"{"a": 1, "a": 2}"#, "config-duplicate-key"),
            (
                r#"{"env": {"x": {"b": 1, "b": 1}}}"#,
                "config-duplicate-key",
            ),
            ("{a: 1}", "config-syntax"),
            ("{'a': 1}", "config-syntax"),
            (r#"{"a": 0x1}"#, "config-syntax"),
        ] {
            assert_eq!(
                parse("wrangler.jsonc", text.as_bytes()),
                Err(rule),
                "{text}"
            );
        }
        assert_eq!(
            parse("wrangler.json", br#"{"a":1,"a":2}"#),
            Err("config-syntax")
        );
        assert_eq!(parse("wrangler.yaml", b""), Err("config-format"));
        let toml = parse(
            "wrangler.toml",
            b"[[d1_databases]]\nbinding = \"DB\"\ndatabase_id = \"x\"\n",
        )
        .unwrap();
        assert_eq!(toml["d1_databases"][0]["database_id"], "x");
    }

    #[test]
    fn a_binding_comes_from_the_environment_or_the_root() {
        let value = config(
            r#"{"account_id":"root","d1_databases":[{"binding":"DB","database_id":"r"}],
            "env":{"staging":{"account_id":"env","d1_databases":[
              {"binding":"DB","database_id":"s","migrations_dir":"db/m",
               "migrations_table":"history","migrations_pattern":"db/m/**/*.sql"}]},
              "bare":{}}}"#,
        );
        let base = path("app");
        let root = select(&value, &base, "DB", None).unwrap();
        assert_eq!(root.database_id, "r");
        assert_eq!(root.account_id.as_deref(), Some("root"));
        assert_eq!(root.dir, path("app/migrations"));
        assert_eq!(root.table, "d1_migrations");
        assert_eq!(root.pattern, "*.sql");
        let staging = select(&value, &base, "DB", Some("staging")).unwrap();
        assert_eq!(staging.account_id.as_deref(), Some("env"));
        assert_eq!(staging.dir, path("app/db/m"));
        assert_eq!(staging.table, "history");
        assert_eq!(staging.pattern, "**/*.sql");
        // Environments do not inherit the root's databases.
        assert_eq!(
            select(&value, &base, "DB", Some("bare")).unwrap_err(),
            refused(BINDING, "binding-missing")
        );
        assert_eq!(
            select(&value, &base, "DB", Some("none")).unwrap_err(),
            refused(ENV, "env-missing")
        );
        assert_eq!(
            select(&value, &base, "OTHER", None).unwrap_err(),
            refused(BINDING, "binding-missing")
        );
        let twice = config(
            r#"{"d1_databases":[{"binding":"DB","database_id":"a"},
            {"binding":"DB","database_id":"b"}]}"#,
        );
        assert_eq!(
            select(&twice, &base, "DB", None).unwrap_err(),
            refused(BINDING, "binding-repeated")
        );
        let escape = config(
            r#"{"d1_databases":[{"binding":"DB","database_id":"a",
            "migrations_dir":"../../out"}]}"#,
        );
        assert_eq!(
            select(&escape, &base, "DB", None).unwrap_err(),
            refused(CONFIG, "path-escape")
        );
    }

    #[test]
    fn patterns_need_their_directory_and_supported_syntax() {
        let with = |entry: &str| {
            config(&format!(
                r#"{{"d1_databases":[{{"binding":"DB","database_id":"a",{entry}}}]}}"#
            ))
        };
        let base = path("");
        // No explicit directory, or another prefix.
        for entry in [
            r#""migrations_pattern":"migrations/*.sql""#,
            r#""migrations_dir":"m","migrations_pattern":"other/*.sql""#,
            r#""migrations_dir":"m","migrations_pattern":"m*.sql""#,
        ] {
            assert_eq!(
                select(&with(entry), &base, "DB", None).unwrap_err(),
                refused(CONFIG, "pattern-dir"),
                "{entry}"
            );
        }
        for pattern in [
            "m/{a,b}.sql",
            "m/@(a).sql",
            "m/+(a).sql",
            "m/?.sql",
            "m/[ab].sql",
            "m/a**.sql",
            "m/.hidden/*.sql",
        ] {
            assert_eq!(
                select(
                    &with(&format!(
                        r#""migrations_dir":"m","migrations_pattern":"{pattern}""#
                    )),
                    &base,
                    "DB",
                    None
                )
                .unwrap_err(),
                refused(CONFIG, "pattern-unsupported"),
                "{pattern}"
            );
        }
        // Both sides are compared after `path.posix.normalize`.
        assert_eq!(
            select(
                &with(r#""migrations_dir":"m","migrations_pattern":"m/../x/*.sql""#),
                &base,
                "DB",
                None
            )
            .unwrap_err(),
            refused(CONFIG, "pattern-dir")
        );
        for (entry, pattern) in [
            (
                r#""migrations_dir":"./m/","migrations_pattern":"m/*/up.sql""#,
                "*/up.sql",
            ),
            (
                r#""migrations_dir":"m","migrations_pattern":"./m//x/../**/*.sql""#,
                "**/*.sql",
            ),
            (
                r#""migrations_dir":".","migrations_pattern":"db/*.sql""#,
                "db/*.sql",
            ),
        ] {
            assert_eq!(
                select(&with(entry), &base, "DB", None).unwrap().pattern,
                pattern,
                "{entry}"
            );
        }
        // Wrangler matches the pattern without its directory, so this is a
        // minimatch comment that matches nothing.
        assert_eq!(
            select(
                &with(r#""migrations_dir":"m","migrations_pattern":"m/#a.sql""#),
                &base,
                "DB",
                None
            )
            .unwrap_err(),
            refused(CONFIG, "pattern-unsupported")
        );
    }

    fn file(name: &str) -> Listed {
        Listed {
            name: Some(name.into()),
            kind: ListedKind::File,
        }
    }

    fn directory(name: &str) -> Listed {
        Listed {
            name: Some(name.into()),
            kind: ListedKind::Directory,
        }
    }

    fn link(name: &str) -> Listed {
        Listed {
            name: Some(name.into()),
            kind: ListedKind::Link { target: "x".into() },
        }
    }

    fn tree(
        entries: Vec<(&'static str, Vec<Listed>)>,
    ) -> impl FnMut(&SourcePath) -> Result<Vec<Listed>, Refused> {
        let mut entries: std::collections::BTreeMap<_, _> = entries.into_iter().collect();
        move |path| {
            Ok(entries
                .remove(path.segments.join("/").as_str())
                .unwrap_or_default())
        }
    }

    fn names(found: &[Found]) -> Vec<&str> {
        found.iter().map(|file| file.name.as_str()).collect()
    }

    #[test]
    fn walking_matches_the_pattern_skips_dot_entries_and_refuses_links() {
        let listing = || {
            tree(vec![
                (
                    "m",
                    vec![
                        file("2_b.sql"),
                        file("1_a.sql"),
                        file("notes.txt"),
                        file(".3_hidden.sql"),
                        directory("nested"),
                        directory(".git"),
                    ],
                ),
                ("m/nested", vec![file("1_n.sql"), file("seed.data")]),
                ("m/.git", vec![file("1_x.sql")]),
            ])
        };
        let dir = path("m");
        let top = walk(&dir, "*.sql", &mut listing()).unwrap();
        assert_eq!(names(&top), ["1_a.sql", "2_b.sql"]);
        assert_eq!(top[0].path, path("m/1_a.sql"));
        let deep = walk(&dir, "**/*.sql", &mut listing()).unwrap();
        assert_eq!(names(&deep), ["1_a.sql", "2_b.sql", "nested/1_n.sql"]);
        // A pattern that matches other files takes them too, as Wrangler does.
        let all = walk(&dir, "**/*", &mut listing()).unwrap();
        assert_eq!(
            names(&all),
            [
                "1_a.sql",
                "2_b.sql",
                "nested/1_n.sql",
                "nested/seed.data",
                "notes.txt"
            ]
        );
        let linked = || {
            tree(vec![(
                "m",
                vec![file("1_a.sql"), link("2_b.sql"), link("lib")],
            )])
        };
        assert_eq!(
            walk(&dir, "*.sql", &mut linked()).unwrap_err(),
            refused(FILES, "file-link")
        );
        // A link the pattern cannot reach is left alone.
        let unreachable = || tree(vec![("m", vec![file("1_a.sql"), link("lib")])]);
        assert_eq!(
            names(&walk(&dir, "*.sql", &mut unreachable()).unwrap()),
            ["1_a.sql"]
        );
        assert_eq!(
            walk(&dir, "**/*.sql", &mut unreachable()).unwrap_err(),
            refused(FILES, "file-link")
        );
    }

    #[test]
    fn a_globstar_refuses_directories_past_the_depth_limit() {
        let deep = || {
            let mut entries = vec![];
            let mut at = String::from("m");
            for _ in 0..MAX_DEPTH {
                entries.push((at.clone(), vec![directory("d")]));
                at.push_str("/d");
            }
            entries.push((at, vec![file("1_deep.sql")]));
            let mut entries: std::collections::BTreeMap<_, _> = entries.into_iter().collect();
            move |path: &SourcePath| {
                Ok(entries.remove(&path.segments.join("/")).unwrap_or_default())
            }
        };
        let dir = path("m");
        assert_eq!(
            walk(&dir, "**/*.sql", &mut deep()).unwrap_err(),
            refused(FILES, "directory-depth")
        );
        // Without `**` the pattern cannot reach that far, so the walk ends.
        assert!(walk(&dir, "*.sql", &mut deep()).unwrap().is_empty());
    }

    #[test]
    fn files_follow_wranglers_order() {
        let ordered = |list: &[&str]| {
            let mut found: Vec<_> = list
                .iter()
                .map(|name| Found {
                    name: (*name).into(),
                    path: path(name),
                })
                .collect();
            order(&mut found).map(|()| {
                names(&found)
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
            })
        };
        // parseInt reads the leading digits before the first `_`.
        assert_eq!(
            ordered(&[
                "10_x.sql",
                "2_y.sql",
                "1e3_e.sql",
                "0x1_d.sql",
                "1.sql",
                "abc.sql"
            ])
            .unwrap(),
            [
                "0x1_d.sql",
                "1.sql",
                "1e3_e.sql",
                "2_y.sql",
                "10_x.sql",
                "abc.sql"
            ]
        );
        // Equal numbers and non-numeric names compare by UTF-16 code units:
        // U+FF61 sorts after U+1F600's surrogates in UTF-16, not in UTF-8.
        assert_eq!(
            ordered(&["1_\u{ff61}.sql", "1_\u{1f600}.sql", "01_a.sql"]).unwrap(),
            ["01_a.sql", "1_\u{1f600}.sql", "1_\u{ff61}.sql"]
        );
        // Segment by segment, then the shorter path.
        assert_eq!(
            ordered(&["2/1_a.sql", "10_a.sql", "2", "2/b.sql"]).unwrap(),
            ["2", "2/1_a.sql", "2/b.sql", "10_a.sql"]
        );
        for name in [" 1_a.sql", "-1_a.sql", "+1_a.sql", "9007199254740992_a.sql"] {
            assert_eq!(
                ordered(&[name, "1_b.sql"]).unwrap_err(),
                refused(FILES, "file-order"),
                "{name}"
            );
        }
        assert!(ordered(&["9007199254740991_a.sql"]).is_ok());
    }

    /// The order `wrangler d1 migrations list --local` printed with
    /// Wrangler 4.147.0 for `migrations/**/*.sql` over these files, which
    /// also held `.hidden/0_h.sql` and `notes.txt`.
    #[test]
    fn walking_matches_wrangler_4_147_0_output() {
        let listing = || {
            tree(vec![
                (
                    "migrations",
                    [
                        "0x1_d.sql",
                        "1e3_e.sql",
                        "1.sql",
                        "1_a.sql",
                        "10_b.sql",
                        "2_c.sql",
                        "02_c.sql",
                        "abc.sql",
                        "Abc.sql",
                        "_x.sql",
                        "\u{ff61}.sql",
                        "\u{1f600}.sql",
                        "9007199254740991_big.sql",
                        "notes.txt",
                    ]
                    .into_iter()
                    .map(file)
                    .chain([directory("2_dir"), directory(".hidden")])
                    .collect(),
                ),
                ("migrations/2_dir", vec![file("1_in.sql"), file("b.sql")]),
                ("migrations/.hidden", vec![file("0_h.sql")]),
            ])
        };
        let found = walk(&path("migrations"), "**/*.sql", &mut listing()).unwrap();
        assert_eq!(
            names(&found),
            [
                "0x1_d.sql",
                "1.sql",
                "1_a.sql",
                "1e3_e.sql",
                "02_c.sql",
                "2_c.sql",
                "2_dir/1_in.sql",
                "2_dir/b.sql",
                "10_b.sql",
                "9007199254740991_big.sql",
                "Abc.sql",
                "_x.sql",
                "abc.sql",
                "\u{1f600}.sql",
                "\u{ff61}.sql",
            ]
        );
    }

    fn hashed_files(names: &[&str]) -> Vec<Hashed> {
        names
            .iter()
            .map(|name| Hashed {
                name: (*name).into(),
                sha256: sha256(name.as_bytes()),
            })
            .collect()
    }

    fn row(id: &str, name: &str) -> Vec<V> {
        vec![
            V::Integer(id.into()),
            V::Text(name.into()),
            V::Text("2024-01-02 03:04:05".into()),
        ]
    }

    #[test]
    fn the_ledger_names_a_leading_run_of_the_files() {
        let files = hashed_files(&["1_a.sql", "2_b.sql", "3_c.sql"]);
        let History::Entries { entries } =
            normalize(&[row("1", "1_a.sql"), row("5", "2_b.sql")], &files).unwrap()
        else {
            panic!()
        };
        let states: Vec<_> = entries
            .iter()
            .map(|e| (e.revision[0].as_str(), e.state))
            .collect();
        assert_eq!(
            states,
            [
                ("1_a.sql", EntryState::Applied),
                ("2_b.sql", EntryState::Applied),
                ("3_c.sql", EntryState::Pending),
            ]
        );
        assert_eq!(entries[1].ordinal.as_deref(), Some("5"));
        assert_eq!(
            entries[0].recorded_at.as_deref(),
            Some("2024-01-02T03:04:05Z")
        );
        assert_eq!(entries[2].checksum.as_ref().unwrap().value, files[2].sha256);
        let code = |rows: &[Vec<V>]| normalize(rows, &files).unwrap_err();
        let at = |row: usize, rule| refused(format!("{POINTER}/rows/{row}"), rule);
        assert_eq!(code(&[row("1", "0_gone.sql")]), at(0, "file-missing"));
        assert_eq!(code(&[row("1", "2_b.sql")]), at(0, "file-order"));
        assert_eq!(code(&[row("0", "1_a.sql")]), at(0, "row-id"));
        assert_eq!(
            code(&[row("1", "1_a.sql"), row("2", "1_a.sql")]),
            at(1, "row-name-repeated")
        );
        let mut late = row("1", "1_a.sql");
        late[2] = V::Text("2024-01-02T03:04:05".into());
        assert_eq!(code(&[late]), at(0, "row-applied-at"));
        let mut unnamed = row("1", "1_a.sql");
        unnamed[1] = V::Null;
        assert_eq!(code(&[unnamed]), at(0, "row-name"));
    }

    #[test]
    fn a_manifest_approves_exactly_the_applied_run() {
        let files = hashed_files(&["1_a.sql", "2_b.sql"]);
        let text = |applied: &str| {
            format!(
                r#"{{"format_revision":1,"account_id":"acc","database_id":"db",
                "source_revision":"{}","applied_migrations":[{applied}]}}"#,
                "a".repeat(40)
            )
        };
        let entry = |name: &str, sha: &str| format!(r#"{{"name":"{name}","sha256":"{sha}"}}"#);
        let good = manifest(text(&entry("1_a.sql", &files[0].sha256)).as_bytes()).unwrap();
        assert_eq!(approve(&good, "acc", "db", &files[..1]), Ok(()));
        assert_eq!(
            approve(&good, "acc", "other", &files[..1]).unwrap_err(),
            refused(MANIFEST, "manifest-database")
        );
        assert_eq!(
            approve(&good, "x", "db", &files[..1]).unwrap_err(),
            refused(MANIFEST, "manifest-account")
        );
        assert_eq!(
            approve(&good, "acc", "db", &files).unwrap_err(),
            refused(MANIFEST, "manifest-applied")
        );
        let changed = manifest(text(&entry("1_a.sql", &"0".repeat(64))).as_bytes()).unwrap();
        assert_eq!(
            approve(&changed, "acc", "db", &files[..1]).unwrap_err(),
            refused(at_file(0), "file-changed")
        );
        let renamed = manifest(text(&entry("1_x.sql", &files[0].sha256)).as_bytes()).unwrap();
        assert_eq!(
            approve(&renamed, "acc", "db", &files[..1]).unwrap_err(),
            refused(format!("{MANIFEST}/applied_migrations/0"), "manifest-name")
        );
        assert_eq!(
            manifest(text(&entry("1_a.sql", "AB")).as_bytes()).unwrap_err(),
            refused(
                format!("{MANIFEST}/applied_migrations/0"),
                "manifest-sha256"
            )
        );
        assert_eq!(
            manifest(br#"{"format_revision":1}"#).unwrap_err(),
            refused(MANIFEST, "document")
        );
    }

    #[test]
    fn only_wranglers_ledger_shape_is_read() {
        use migra_sqlite_schema::{catalog::Entry as Object, ledger::Definition};
        let definition = |sql: &str| Definition {
            table: "d1_migrations".into(),
            sql: sql.into(),
            strict: false,
            without_rowid: false,
            columns: vec![],
        };
        // As `sqlite_schema` keeps what Wrangler 4.147.0 runs.
        let wrangler = "CREATE TABLE \"d1_migrations\"(\n\t\tid         INTEGER PRIMARY KEY AUTOINCREMENT,\n\t\tname       TEXT UNIQUE,\n\t\tapplied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL\n)";
        let table = Object {
            kind: "table".into(),
            name: "d1_migrations".into(),
            table: "d1_migrations".into(),
            sql: Some(wrangler.into()),
        };
        let auto = Object {
            kind: "index".into(),
            name: "sqlite_autoindex_d1_migrations_1".into(),
            table: "d1_migrations".into(),
            sql: None,
        };
        assert_eq!(shape(&definition(wrangler), &[&table, &auto]), Ok(()));
        let trigger = Object {
            kind: "trigger".into(),
            name: "t".into(),
            table: "d1_migrations".into(),
            sql: Some("CREATE TRIGGER t ...".into()),
        };
        assert_eq!(
            shape(&definition(wrangler), &[&table, &trigger]),
            Err("ledger-trigger")
        );
        for sql in [
            "CREATE TABLE d1_migrations(id INTEGER PRIMARY KEY, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)",
            "CREATE TABLE d1_migrations(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL, extra TEXT)",
            "CREATE TABLE d1_migrations(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL) STRICT",
        ] {
            assert_eq!(
                shape(&definition(sql), &[&table]),
                Err("ledger-shape"),
                "{sql}"
            );
        }
    }

    #[test]
    fn replay_reaches_the_schema_the_applied_files_leave() {
        let files: [&[u8]; 2] = [
            b"CREATE TABLE a (id INTEGER PRIMARY KEY);\n",
            b"ALTER TABLE a ADD COLUMN note TEXT;\r\nCREATE INDEX a_note ON a (note);",
        ];
        let catalog = replayed(&files, "d1_migrations").unwrap();
        let mut names: Vec<_> = catalog.objects.iter().map(|o| o.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["a", "a_note"]);
        // The ledger is Wrangler's own; a file touching it stops the replay.
        let files: [&[u8]; 2] = [
            b"CREATE TABLE a (id INTEGER);",
            b"INSERT INTO d1_migrations (name) VALUES ('x');",
        ];
        assert_eq!(replayed(&files, "d1_migrations").unwrap_err(), Some(1));
    }

    #[test]
    fn replay_keeps_the_indexes_of_unique_constraints() {
        let files: [&[u8]; 1] = [
            b"CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE);\n",
        ];
        let catalog = replayed(&files, "d1_migrations").unwrap();
        assert!(
            catalog
                .objects
                .iter()
                .any(|o| o.name == "sqlite_autoindex_customers_1"),
            "{catalog:?}"
        );
    }
}
