//! The built-in SQLx 0.8.6 history reader.
//!
//! SQLx keeps `_sqlx_migrations(version, description, installed_on, success,
//! checksum, execution_time)` without a schema, so the connection's
//! `search_path` places it. PostgreSQL reads it in the named schema, or in
//! the only registered one; SQLite reads it in `main`. Each row becomes one
//! entry keyed by its version. Given a migrations directory, the forward
//! files are found the way SQLx 0.8.6 resolves one and each applied version
//! must have its file with the same SHA-384 of the raw bytes.
use crate::history_table::{Admitted, Engine, LiveRequest};
use crate::initialization_command::Publications;
use migra_app::{
    execution::{LedgerColumn, LedgerObservationSpec, LedgerScalar, LedgerValue},
    foundation::{CallContext, PortError},
};
use migra_contracts::{
    cli::SqlxHistoryInput,
    external_history::{Checksum, ChecksumScope, Entry, EntryState, History, SQLX, timestamp},
    storage::SourcePath,
};
use migra_core::{ScalarSemantics, StandardScalars};
use migra_platform::ListedKind;
use sha2::{Digest as _, Sha384};

pub(crate) const TABLE: &str = "_sqlx_migrations";
const POINTER: &str = "/body/intent/sqlx";
const SCHEMA: &str = "/body/intent/sqlx/schema";
pub(crate) const DIR: &str = "/body/intent/sqlx/migrations_dir";

fn at_version(version: i64) -> String {
    format!("{DIR}/versions/{version}")
}

/// A refusal with the input position it names.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refused {
    pub pointer: String,
    pub rule: &'static str,
}

fn refused(pointer: String, rule: &'static str) -> Refused {
    Refused { pointer, rule }
}

/// One forward migration file: its version and where it is read from. A
/// link is read at its target inside the project root.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Found {
    pub version: i64,
    pub path: SourcePath,
    /// Found through a symbolic link; `path` is the link's target.
    pub link: bool,
}

/// A listed child of the migrations directory; `None` names a file whose
/// name is not UTF-8.
pub(crate) struct Listed {
    pub name: Option<String>,
    pub kind: ListedKind,
}

/// Apply the SQLx 0.8.6 resolve rules to one directory listing: only
/// top-level files whose name splits at the first `_` into an `i64` version
/// and a rest ending in `.sql`. Directories are skipped, a non-`i64` version
/// fails the whole directory as in SQLx, `.down.sql` files are not forward,
/// and a forward version may appear once.
pub(crate) fn resolve(dir: &SourcePath, mut listed: Vec<Listed>) -> Result<Vec<Found>, Refused> {
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    let mut found: Vec<Found> = vec![];
    for entry in listed {
        if matches!(entry.kind, ListedKind::Directory) {
            continue;
        }
        let Some(name) = entry.name else {
            return Err(refused(DIR.into(), "file-name-encoding"));
        };
        let Some((version, rest)) = name.split_once('_') else {
            continue;
        };
        if !rest.ends_with(".sql") {
            continue;
        }
        let version: i64 = version
            .parse()
            .map_err(|_| refused(DIR.into(), "file-version"))?;
        if rest.ends_with(".down.sql") {
            continue;
        }
        let (path, link) = match entry.kind {
            ListedKind::File => (
                SourcePath {
                    segments: dir.segments.iter().cloned().chain([name]).collect(),
                },
                false,
            ),
            ListedKind::Link { target } => (
                linked(dir, &target).ok_or_else(|| refused(at_version(version), "file-link"))?,
                true,
            ),
            _ => return Err(refused(at_version(version), "file-kind")),
        };
        if found.iter().any(|known| known.version == version) {
            return Err(refused(at_version(version), "version-repeated"));
        }
        found.push(Found {
            version,
            path,
            link,
        });
    }
    found.sort_by_key(|file| file.version);
    Ok(found)
}

/// The project path a relative link target names from `dir`, if it stays
/// inside the project root. Absolute targets are refused: the root is known
/// only as an opened directory.
fn linked(dir: &SourcePath, target: &std::ffi::OsStr) -> Option<SourcePath> {
    let target = target.to_str()?;
    if target.is_empty() || target.starts_with('/') || target.starts_with('\\') {
        return None;
    }
    if cfg!(windows) && target.as_bytes().get(1) == Some(&b':') {
        return None;
    }
    let mut segments = dir.segments.clone();
    for part in target.split(['/', '\\']) {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            part => segments.push(part.into()),
        }
    }
    (!segments.is_empty()).then_some(SourcePath { segments })
}

/// The children of a directory inside the project root.
pub(crate) fn list(
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    path: &SourcePath,
    call: &CallContext,
) -> Result<Vec<Listed>, migra_platform::PlatformErrorCode> {
    let relative = migra_platform::RelativePath {
        segments: path
            .segments
            .iter()
            .map(|segment| migra_platform::paths::native_path(segment.as_ref()))
            .collect(),
    };
    let mut context = crate::local_initialization::native(call);
    context.max_write_bytes = 0;
    context.max_entries = 4096;
    Ok(roots
        .source()
        .list(&relative, &context)
        .map_err(|cause| cause.code)?
        .into_iter()
        .map(|entry| Listed {
            name: match entry.name {
                migra_platform::NativePath::Unix { bytes } => String::from_utf8(bytes).ok(),
                migra_platform::NativePath::Windows { utf16 } => String::from_utf16(&utf16).ok(),
            },
            kind: entry.kind,
        })
        .collect())
}

/// List the migrations directory inside the project root and resolve its
/// forward files.
pub(crate) fn discover(
    roots: &migra_host::local_roots::RegisteredLocalRoots,
    dir: &migra_contracts::cli::PathInput,
    call: &CallContext,
    publications: &Publications,
) -> Result<Vec<Found>, PortError> {
    let invalid = |rule| publications.history_input(DIR, rule);
    let path = crate::drafts::path(&dir.0).ok_or_else(|| invalid("path"))?;
    let listed = list(roots, &path, call).map_err(|code| match code {
        migra_platform::PlatformErrorCode::Missing => invalid("directory-missing"),
        migra_platform::PlatformErrorCode::BudgetExceeded => invalid("directory-limit"),
        code => publications.error(crate::local_errors::native(&code), "adoption.sqlx-files"),
    })?;
    let found = resolve(&path, listed)
        .map_err(|refused| publications.history_input(&refused.pointer, refused.rule))?;
    // A link target must itself be a regular file: every component of the
    // read is opened without following links.
    for file in found.iter().filter(|file| file.link) {
        let relative = migra_platform::RelativePath {
            segments: file
                .path
                .segments
                .iter()
                .map(|segment| migra_platform::paths::native_path(segment.as_ref()))
                .collect(),
        };
        let mut context = crate::local_initialization::native(call);
        context.max_write_bytes = 0;
        if roots.source().read(relative, 1 << 20, context).is_err() {
            return Err(publications.history_input(&at_version(file.version), "file-link"));
        }
    }
    Ok(found)
}

/// The file requests to capture for `found`, in version order.
pub(crate) fn requests(found: &[Found]) -> Vec<crate::history_input::FileRequest> {
    found
        .iter()
        .map(|file| crate::history_input::FileRequest {
            pointer: at_version(file.version),
            path: file.path.clone(),
        })
        .collect()
}

/// One captured forward file: its version and SHA-384 in lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hashed {
    pub version: i64,
    pub sha384: String,
}

/// Hash captured files. SQLx reads them as UTF-8 text, so other bytes are
/// refused; the hash covers the bytes as captured, without normalization.
pub(crate) fn hashed(
    found: &[Found],
    captured: &[crate::history_input::Captured<Vec<u8>>],
) -> Result<Vec<Hashed>, Refused> {
    found
        .iter()
        .map(|file| {
            let pointer = at_version(file.version);
            let bytes = captured
                .iter()
                .find(|captured| captured.pointer == pointer)
                .ok_or_else(|| refused(pointer.clone(), "file-missing"))?;
            std::str::from_utf8(&bytes.document)
                .map_err(|_| refused(pointer.clone(), "file-encoding"))?;
            Ok(Hashed {
                version: file.version,
                sha384: Sha384::digest(&bytes.document)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            })
        })
        .collect()
}

/// The ledger columns of SQLx 0.8.6 on `engine`.
pub(crate) fn spec(engine: Engine) -> LedgerObservationSpec {
    let column = |name: &str, scalar| LedgerColumn {
        name: name.into(),
        scalar,
    };
    let (installed, success) = match engine {
        Engine::Postgres => (LedgerScalar::Timestamp, LedgerScalar::Boolean),
        Engine::Sqlite => (LedgerScalar::Text, LedgerScalar::Integer),
    };
    LedgerObservationSpec {
        source_id: StandardScalars
            .name(SQLX.into())
            .expect("fixed source name"),
        schema: None,
        table: TABLE.into(),
        columns: vec![
            column("version", LedgerScalar::Integer),
            column("description", LedgerScalar::Text),
            column("installed_on", installed),
            column("success", success),
            column("checksum", LedgerScalar::Blob),
            column("execution_time", LedgerScalar::Integer),
        ],
        key: vec!["version".into()],
    }
}

/// `installed_on` as UTC RFC 3339. PostgreSQL already reads it so; SQLite
/// stores `YYYY-MM-DD HH:MM:SS` in UTC.
fn recorded_at(value: &LedgerValue) -> Option<Option<String>> {
    match value {
        LedgerValue::Null => Some(None),
        LedgerValue::Timestamp(text) if timestamp(text) => Some(Some(text.clone())),
        LedgerValue::Text(text) => {
            let bytes = text.as_bytes();
            let shaped = bytes.len() == 19
                && bytes[10] == b' '
                && bytes
                    .iter()
                    .enumerate()
                    .all(|(i, b)| matches!(i, 4 | 7 | 10 | 13 | 16) || b.is_ascii_digit());
            let value = format!("{}T{}Z", text.get(..10)?, text.get(11..)?);
            (shaped && timestamp(&value)).then_some(Some(value))
        }
        _ => None,
    }
}

/// The first unresolved version: its input position and state.
type Held = Option<(String, &'static str)>;

/// Turn ledger rows (in version order) into entries, then hold an
/// unresolved version and compare files when they were given. Forward files
/// without a row are `pending` entries.
pub(crate) fn normalize(
    rows: &[Vec<LedgerValue>],
    files: Option<&[Hashed]>,
) -> Result<(History, Held), Refused> {
    let row_at = |at: usize| format!("{POINTER}/rows/{at}");
    let mut entries = Vec::with_capacity(rows.len());
    let mut held = None;
    let mut versions = std::collections::BTreeSet::new();
    for (at, row) in rows.iter().enumerate() {
        let [
            version,
            _description,
            installed_on,
            success,
            checksum,
            execution_time,
        ] = row.as_slice()
        else {
            return Err(refused(row_at(at), "row-shape"));
        };
        let LedgerValue::Integer(version) = version else {
            return Err(refused(row_at(at), "row-version"));
        };
        let number: i64 = version
            .parse()
            .map_err(|_| refused(row_at(at), "row-version"))?;
        versions.insert(number);
        let recorded_at =
            recorded_at(installed_on).ok_or_else(|| refused(row_at(at), "row-installed-on"))?;
        let applied = match success {
            LedgerValue::Boolean(value) => *value,
            LedgerValue::Integer(value) if value == "0" || value == "1" => value == "1",
            _ => return Err(refused(row_at(at), "row-success")),
        };
        let LedgerValue::Blob(checksum) = checksum else {
            return Err(refused(row_at(at), "row-checksum"));
        };
        if checksum.len() != 96 {
            return Err(refused(row_at(at), "row-checksum"));
        }
        // -1 is the time SQLx writes before its commit; it is applied.
        if !matches!(execution_time, LedgerValue::Integer(value) if value.parse::<i64>().is_ok()) {
            return Err(refused(row_at(at), "row-execution-time"));
        }
        if !applied && held.is_none() {
            held = Some((format!("{POINTER}/versions/{number}"), "failed"));
        }
        entries.push(Entry {
            record_key: vec![version.clone()],
            revision: vec![version.clone()],
            state: if applied {
                EntryState::Applied
            } else {
                EntryState::Failed
            },
            parents: None,
            ordinal: Some(version.clone()),
            recorded_at,
            source_status: None,
            checksum: Some(Checksum {
                algorithm: "sha384".into(),
                scope: ChecksumScope::FileBytes,
                value: checksum.clone(),
            }),
        });
    }
    if held.is_none()
        && let Some(files) = files
    {
        for entry in &entries {
            let version: i64 = entry.record_key[0].parse().expect("parsed above");
            let file = files
                .iter()
                .find(|file| file.version == version)
                .ok_or_else(|| refused(at_version(version), "file-missing"))?;
            if entry.checksum.as_ref().map(|c| &c.value) != Some(&file.sha384) {
                return Err(refused(at_version(version), "file-checksum"));
            }
        }
        for file in files
            .iter()
            .filter(|file| !versions.contains(&file.version))
        {
            let version = file.version.to_string();
            entries.push(Entry {
                record_key: vec![version.clone()],
                revision: vec![version.clone()],
                state: EntryState::Pending,
                parents: None,
                ordinal: Some(version),
                recorded_at: None,
                source_status: None,
                checksum: Some(Checksum {
                    algorithm: "sha384".into(),
                    scope: ChecksumScope::FileBytes,
                    value: file.sha384.clone(),
                }),
            });
        }
    }
    let history = History::Entries { entries };
    history
        .validate("")
        .map_err(|violation| refused(POINTER.into(), violation.code))?;
    Ok((history, held))
}

/// The live request of `--sqlx-history`: the ledger in the named or implied
/// schema and, when a directory was given, its captured forward files.
pub(crate) fn request<'a>(
    input: &SqlxHistoryInput,
    engine: Engine,
    files: Option<Vec<Hashed>>,
    input_digest: Option<migra_contracts::Digest>,
    publications: &'a Publications,
) -> LiveRequest<'a> {
    LiveRequest {
        pointer: POINTER.into(),
        schema: input.schema.clone(),
        schema_pointer: SCHEMA.into(),
        spec: spec(engine),
        source_type: SQLX,
        input_digest,
        sequence: false,
        create: None,
        shape: None,
        admit: Box::new(move |rows| {
            if rows.len() > crate::history_table::MAX_ROWS {
                return Err(publications.history_input(POINTER, "rows-limit"));
            }
            let (history, held) = normalize(rows, files.as_deref())
                .map_err(|refused| publications.history_input(&refused.pointer, refused.rule))?;
            if let Some((entry, state)) = held {
                return Err(publications.history_incomplete(SQLX, &entry, state));
            }
            Ok(Admitted {
                history,
                checksum_matched: files.as_ref().map(|_| true),
            })
        }),
    }
}

/// Digest over the captured file digests in version order, standing for
/// the directory as compared.
pub(crate) fn files_digest(
    found: &[Found],
    captured: &[crate::history_input::Captured<Vec<u8>>],
) -> Option<migra_contracts::Digest> {
    let files: Vec<_> = found
        .iter()
        .map(|file| {
            let pointer = at_version(file.version);
            captured
                .iter()
                .find(|captured| captured.pointer == pointer)
                .map(|captured| {
                    serde_json::json!({"version": file.version.to_string(),
                        "path": file.path.segments, "digest": captured.digest})
                })
        })
        .collect::<Option<_>>()?;
    migra_contracts::codec::canonical_json(
        "migra/adoption-sqlx-files/1/jcs-rfc8785-v1",
        &serde_json::Value::Array(files),
    )
    .ok()
    .map(|document| document.digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use LedgerValue as V;

    fn dir() -> SourcePath {
        SourcePath {
            segments: vec!["migrations".into()],
        }
    }

    fn file(name: &str) -> Listed {
        Listed {
            name: Some(name.into()),
            kind: ListedKind::File,
        }
    }

    #[test]
    fn directories_resolve_as_sqlx_does() {
        let found = resolve(
            &dir(),
            vec![
                file("2_add.up.sql"),
                file("2_add.down.sql"),
                file("-1_neg.sql"),
                file("0_zero.sql"),
                file("README.md"),
                file("noversion.sql"),
                file("3_notes.txt"),
                Listed {
                    name: Some("9_nested.sql".into()),
                    kind: ListedKind::Directory,
                },
                Listed {
                    name: Some("5_linked.sql".into()),
                    kind: ListedKind::Link {
                        target: "../shared/5.sql".into(),
                    },
                },
            ],
        )
        .unwrap();
        let versions: Vec<_> = found.iter().map(|f| f.version).collect();
        assert_eq!(versions, [-1, 0, 2, 5]);
        assert_eq!(found[2].path.segments, ["migrations", "2_add.up.sql"]);
        assert_eq!(found[3].path.segments, ["shared", "5.sql"]);
        let code = |listed| resolve(&dir(), listed).unwrap_err();
        assert_eq!(
            code(vec![file("x1_bad.sql")]),
            refused(DIR.into(), "file-version")
        );
        assert_eq!(
            code(vec![file("1_a.sql"), file("1_b.up.sql")]),
            refused(at_version(1), "version-repeated")
        );
        assert_eq!(
            code(vec![Listed {
                name: None,
                kind: ListedKind::File
            }]),
            refused(DIR.into(), "file-name-encoding")
        );
        for target in ["/etc/x.sql", "../../x.sql"] {
            assert_eq!(
                code(vec![Listed {
                    name: Some("1_l.sql".into()),
                    kind: ListedKind::Link {
                        target: target.into()
                    },
                }]),
                refused(at_version(1), "file-link"),
                "{target}"
            );
        }
    }

    fn row(version: &str, success: V, checksum: &str) -> Vec<V> {
        vec![
            V::Integer(version.into()),
            V::Text("init".into()),
            V::Text("2024-05-06 07:08:09".into()),
            success,
            V::Blob(checksum.into()),
            V::Integer("-1".into()),
        ]
    }

    #[test]
    fn rows_become_entries_and_files_must_match() {
        let a = "ab".repeat(48);
        let b = "cd".repeat(48);
        let (history, held) = normalize(
            &[
                row("1", V::Integer("1".into()), &a),
                row("2", V::Boolean(true), &b),
            ],
            None,
        )
        .unwrap();
        assert!(held.is_none());
        let History::Entries { entries } = &history else {
            panic!()
        };
        assert_eq!(entries[0].record_key, ["1"]);
        assert_eq!(entries[0].ordinal.as_deref(), Some("1"));
        assert_eq!(
            entries[0].recorded_at.as_deref(),
            Some("2024-05-06T07:08:09Z")
        );
        assert_eq!(entries[1].state, EntryState::Applied);
        let files = [
            Hashed {
                version: 1,
                sha384: a.clone(),
            },
            Hashed {
                version: 2,
                sha384: b.clone(),
            },
            Hashed {
                version: 3,
                sha384: a.clone(),
            },
        ];
        let rows = [
            row("1", V::Integer("1".into()), &a),
            row("2", V::Integer("1".into()), &b),
        ];
        let (history, _) = normalize(&rows, Some(&files)).unwrap();
        let History::Entries { entries } = &history else {
            panic!()
        };
        assert_eq!(entries[2].state, EntryState::Pending);
        assert_eq!(
            normalize(&rows, Some(&files[1..])).unwrap_err(),
            refused(at_version(1), "file-missing")
        );
        let changed = [
            files[0].clone(),
            Hashed {
                version: 2,
                sha384: a.clone(),
            },
        ];
        assert_eq!(
            normalize(&rows, Some(&changed)).unwrap_err(),
            refused(at_version(2), "file-checksum")
        );
        // A dirty version holds the plan before any file comparison.
        let (_, held) = normalize(&[row("4", V::Integer("0".into()), &a)], Some(&files)).unwrap();
        assert_eq!(held, Some((format!("{POINTER}/versions/4"), "failed")));
        for bad in [
            row("1", V::Integer("2".into()), &a),
            row("1", V::Integer("1".into()), "00"),
        ] {
            assert!(normalize(&[bad], None).is_err());
        }
        let mut late = row("1", V::Integer("1".into()), &a);
        late[2] = V::Text("2024-05-06T07:08:09".into());
        assert_eq!(
            normalize(&[late], None).unwrap_err(),
            refused(format!("{POINTER}/rows/0"), "row-installed-on")
        );
    }

    #[test]
    fn a_file_between_applied_versions_is_pending() {
        let a = "ab".repeat(48);
        let top = i64::MAX.to_string();
        let rows = [
            row("-5", V::Integer("1".into()), &a),
            row(&top, V::Integer("1".into()), &a),
        ];
        let files = [-5, 0, i64::MAX].map(|version| Hashed {
            version,
            sha384: a.clone(),
        });
        let (history, _) = normalize(&rows, Some(&files)).unwrap();
        let History::Entries { entries } = history else {
            panic!()
        };
        let states: Vec<_> = entries
            .iter()
            .map(|entry| (entry.record_key[0].as_str(), entry.state))
            .collect();
        assert_eq!(
            states,
            [
                ("-5", EntryState::Applied),
                (top.as_str(), EntryState::Applied),
                ("0", EntryState::Pending),
            ]
        );
        // Beyond 64 bits is not a SQLx version.
        let wide = row("9223372036854775808", V::Integer("1".into()), &a);
        assert_eq!(
            normalize(&[wide], None).unwrap_err(),
            refused(format!("{POINTER}/rows/0"), "row-version")
        );
    }

    #[test]
    fn postgres_reads_typed_columns() {
        let columns: Vec<_> = spec(Engine::Postgres)
            .columns
            .into_iter()
            .map(|c| c.scalar)
            .collect();
        assert_eq!(columns[2], LedgerScalar::Timestamp);
        assert_eq!(columns[3], LedgerScalar::Boolean);
        let (history, _) = normalize(
            &[vec![
                V::Integer("20240101000000".into()),
                V::Text("init".into()),
                V::Timestamp("2024-01-01T00:00:00.123456Z".into()),
                V::Boolean(true),
                V::Blob("ab".repeat(48)),
                V::Integer("1500".into()),
            ]],
            None,
        )
        .unwrap();
        let History::Entries { entries } = history else {
            panic!()
        };
        assert_eq!(
            entries[0].recorded_at.as_deref(),
            Some("2024-01-01T00:00:00.123456Z")
        );
    }
}
