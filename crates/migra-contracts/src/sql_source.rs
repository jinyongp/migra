//! Operator document that names the SQL files continuing an adopted history.
//!
//! It is parsed with [`crate::codec::parse_json`], which rejects duplicate
//! keys, and decoded into these types, which reject unknown fields.
//! [`SqlSource::validate`] checks the rules that types alone cannot express.
use crate::external_history::{SQLX, Violation, identifier, name, ordinal, text, violation};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const KIND: &str = "migra.sql_source";
/// The session advisory lock tern takes while it migrates.
pub const TERN_LOCK: &str = "9628173550095224";
const MAX_VALUES: usize = 64;
const MAX_SCHEMAS: usize = 16;
const MAX_COLUMNS: usize = 32;
const MAX_CHECKS: usize = 32;
const MAX_VERSION_TABLES: usize = 4;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SqlSource {
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^migra\.sql_source$")))]
    pub kind: String,
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub format_revision: u32,
    /// The adopted history source these files continue.
    pub source_id: String,
    /// Directory of the files, relative to the project root.
    pub directory: String,
    pub format: FileFormat,
    /// Values for `{{.name}}`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub values: BTreeMap<String, Value>,
    pub record: Record,
    /// Session advisory lock the earlier tool takes, a signed 64-bit decimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub lock: Option<String>,
    /// Where unqualified names are looked up. New objects go to the first one,
    /// so it must be a registered schema. Omission means the registered
    /// schemas in their registered order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub search_path: Option<Vec<String>>,
    /// What an empty database starts from instead of the earlier files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("not" = {"type":"null"})))]
    pub baseline: Option<Baseline>,
    /// Tables of the registered schemas besides the history whose only row
    /// repeats the version, for readers other than the earlier tool. A plan
    /// keeps them apart, as [`crate::postgres::VersionTables`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub version_tables: Vec<VersionTable>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VersionTable {
    pub schema: String,
    pub table: String,
    pub column: String,
}

/// A SQL file that stands for every version up to its own.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Baseline {
    /// Relative to the project root.
    pub file: String,
    /// Recorded as it is written here.
    #[cfg_attr(feature = "schema", schemars(regex(pattern = r"^[0-9]{1,19}$")))]
    pub version: String,
    pub history: BaselineHistory,
}

/// The history table the file leaves. An adoption would read it the same way.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum BaselineHistory {
    /// `path` is a `migra.external_history_table_map` for `source_id`.
    TableMap { path: String },
    /// SQLx's own table.
    Sqlx {},
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum FileFormat {
    /// The whole file is applied.
    Plain,
    /// The part above tern's separator line is applied.
    Tern,
}

/// A value put into the file as it is. The type decides what it may contain.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Value {
    /// An SQL name that needs no quotes.
    Identifier { value: String },
    /// Text that cannot end the quotes the file puts around it.
    Text { value: String },
}

impl Value {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Identifier { value } | Self::Text { value } => value,
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::Identifier { value } => {
                value.len() <= 63
                    && value
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }
            Self::Text { value } => {
                text(value)
                    && !value
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '\'' | '"' | '\\' | '$'))
            }
        }
    }
}

/// How an applied file is written to the earlier tool's history table.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Record {
    /// One row holds the version; it moves to the file's version.
    Advance {},
    /// Every file adds a row.
    Insert {
        columns: BTreeMap<String, RecordValue>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RecordValue {
    /// The number the file name starts with.
    Version {},
    FileName {},
    Checksum {
        of: ChecksumOf,
        algorithm: ChecksumAlgorithm,
        encoding: ChecksumEncoding,
    },
    AppliedAt {},
    /// The text form of a value of the column's type.
    Constant {
        value: String,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ChecksumOf {
    /// The bytes of the original file.
    File,
    /// The applied part after values are filled in.
    Rendered,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ChecksumAlgorithm {
    Sha256,
    Sha384,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum ChecksumEncoding {
    /// Lowercase hexadecimal text.
    Hex,
    Bytes,
}

/// The TOML file next to an SQL file, `.checks.toml` in place of its `.sql`.
/// The earlier tool does not read it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileChecks {
    pub checks: Vec<FileCheck>,
}

/// A query that has to return `true`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileCheck {
    pub name: String,
    pub when: CheckPhase,
    /// Takes the same values as the SQL file.
    pub sql: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CheckPhase {
    /// Right before the first statement of the file.
    Before,
    /// After its last statement and what waited for the end.
    After,
}

impl FileChecks {
    pub fn validate(&self) -> Result<(), Violation> {
        if self.checks.is_empty() || self.checks.len() > MAX_CHECKS {
            return Err(violation("sql-checks.count", ""));
        }
        let mut names = BTreeSet::new();
        for (at, check) in self.checks.iter().enumerate() {
            let known = |b: u8| b.is_ascii_alphanumeric() || b"_.-".contains(&b);
            if check.name.is_empty()
                || check.name.len() > 64
                || !check.name.bytes().all(known)
                || !names.insert(&check.name)
            {
                return Err(violation("sql-checks.name", format!("/{at}/name")));
            }
        }
        Ok(())
    }
}

/// A name `{{.name}}` can use.
pub fn value_name(value: &str) -> bool {
    value.len() <= 128
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl SqlSource {
    pub fn validate(&self) -> Result<(), Violation> {
        if self.kind != KIND {
            return Err(violation("sql-source.kind", "/kind"));
        }
        if self.format_revision != 1 {
            return Err(violation("sql-source.format-revision", "/format_revision"));
        }
        if !name(&self.source_id) {
            return Err(violation("sql-source.source-id", "/source_id"));
        }
        if !text(&self.directory) {
            return Err(violation("sql-source.directory", "/directory"));
        }
        if self.values.len() > MAX_VALUES {
            return Err(violation("sql-source.values", "/values"));
        }
        for (name, value) in &self.values {
            if !value_name(name) {
                return Err(violation("sql-source.value-name", "/values"));
            }
            if !value.valid() {
                return Err(violation("sql-source.value", format!("/values/{name}")));
            }
        }
        // tern itself keeps one row. Other tools run files with its separator
        // and keep a row for each.
        if let Record::Insert { columns } = &self.record {
            let valid = !columns.is_empty()
                && columns.len() <= MAX_COLUMNS
                && columns.iter().all(|(column, value)| {
                    identifier(column)
                        && !matches!(value, RecordValue::Constant { value } if value.contains('\0') || value.len() > 1024)
                });
            // Without either, the earlier tool could not tell files apart.
            let named = columns
                .values()
                .any(|value| matches!(value, RecordValue::Version {} | RecordValue::FileName {}));
            // A plan fixes one checksum for each file.
            let checksums = columns
                .values()
                .filter(|value| matches!(value, RecordValue::Checksum { .. }))
                .count();
            if !valid || !named || checksums > 1 {
                return Err(violation("sql-source.record-columns", "/record/columns"));
            }
        }
        if self.lock.as_deref().is_some_and(|lock| !ordinal(lock)) {
            return Err(violation("sql-source.lock", "/lock"));
        }
        if let Some(schemas) = &self.search_path {
            let distinct: BTreeSet<_> = schemas.iter().collect();
            // PostgreSQL reads `$user` as the role's name even when quoted.
            if schemas.is_empty()
                || schemas.len() > MAX_SCHEMAS
                || distinct.len() != schemas.len()
                || !schemas
                    .iter()
                    .all(|schema| identifier(schema) && schema != "$user" && schema != "_migra")
            {
                return Err(violation("sql-source.search-path", "/search_path"));
            }
        }
        if let Some(baseline) = &self.baseline {
            if !text(&baseline.file) {
                return Err(violation("sql-source.baseline-file", "/baseline/file"));
            }
            let digits = baseline.version.bytes().all(|b| b.is_ascii_digit());
            if !digits || baseline.version.parse::<i64>().is_err() {
                return Err(violation(
                    "sql-source.baseline-version",
                    "/baseline/version",
                ));
            }
            let known = match &baseline.history {
                BaselineHistory::TableMap { path } => text(path) && self.source_id != SQLX,
                BaselineHistory::Sqlx {} => self.source_id == SQLX,
            };
            if !known {
                return Err(violation(
                    "sql-source.baseline-history",
                    "/baseline/history",
                ));
            }
        }
        let mut tables = BTreeSet::new();
        for (at, table) in self.version_tables.iter().enumerate() {
            let names = [&table.schema, &table.table, &table.column];
            if at == MAX_VERSION_TABLES
                || !names.into_iter().all(|name| identifier(name))
                || !tables.insert((&table.schema, &table.table))
            {
                return Err(violation(
                    "sql-source.version-tables",
                    format!("/version_tables/{at}"),
                ));
            }
        }
        Ok(())
    }

    /// The advisory lock to take with the earlier tool, if one is known.
    pub fn advisory_lock(&self) -> Option<&str> {
        self.lock.as_deref().or(match self.format {
            FileFormat::Tern => Some(TERN_LOCK),
            FileFormat::Plain => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn source(change: impl FnOnce(&mut serde_json::Value)) -> Result<SqlSource, &'static str> {
        let mut value = json!({"kind":KIND,"format_revision":1,"source_id":"app","directory":"db/sql",
            "format":"plain","record":{"type":"insert","columns":{
                "version":{"type":"version"},"success":{"type":"constant","value":"true"},
                "checksum":{"type":"checksum","of":"file","algorithm":"sha384","encoding":"bytes"}}}});
        change(&mut value);
        let source: SqlSource = serde_json::from_value(value).map_err(|_| "shape")?;
        source.validate().map_err(|violation| violation.code)?;
        Ok(source)
    }

    fn baseline() -> serde_json::Value {
        json!({"file":"db/baseline.sql","version":"0100","history":{"type":"table_map","path":"map.json"}})
    }

    #[test]
    fn checks_have_a_name_of_their_own() {
        let checks = |names: &[&str]| {
            let checks: Vec<_> = names
                .iter()
                .map(|name| json!({"name":name,"when":"before","sql":"SELECT true"}))
                .collect();
            serde_json::from_value::<FileChecks>(json!({ "checks": checks }))
                .unwrap()
                .validate()
                .map_err(|violation| (violation.code, violation.pointer))
        };
        checks(&["no-duplicates", "A_1.b"]).unwrap();
        let count = Err(("sql-checks.count", String::new()));
        assert_eq!(checks(&[]), count);
        assert_eq!(checks(&["a"; 33]), count);
        for names in [["a", ""], ["a", "a"], ["a", "b c"], ["a", "검사"]] {
            let broken = Err(("sql-checks.name", "/1/name".to_owned()));
            assert_eq!(checks(&names), broken, "{names:?}");
        }
        for value in [
            json!({}),
            json!({"checks":[{"name":"a","when":"during","sql":"SELECT true"}]}),
            json!({"checks":[{"name":"a","when":"before"}]}),
            json!({"checks":[{"name":"a","when":"before","sql":"SELECT true","skip":true}]}),
        ] {
            assert!(serde_json::from_value::<FileChecks>(value).is_err());
        }
    }

    #[test]
    fn documents_and_their_broken_rules() {
        assert_eq!(source(|_| {}).unwrap().advisory_lock(), None);
        let tern = source(|v| {
            v["format"] = json!("tern");
            v["record"] = json!({"type":"advance"});
            v["values"] = json!({"schema":{"type":"identifier","value":"App_1"}});
            v["search_path"] = json!(["app", "public"]);
        })
        .unwrap();
        assert_eq!(tern.advisory_lock(), Some(TERN_LOCK));
        source(|v| v["format"] = json!("tern")).unwrap();
        source(|v| v["baseline"] = baseline()).unwrap();
        source(|v| {
            v["source_id"] = json!("sqlx");
            v["baseline"] = baseline();
            v["baseline"]["history"] = json!({"type":"sqlx"});
        })
        .unwrap();
        type Change = fn(&mut serde_json::Value);
        let broken: [(&str, Change); 25] = [
            ("sql-source.version-tables", |v| {
                v["version_tables"] = json!([{"schema":"app","table":"version","column":""}])
            }),
            ("sql-source.version-tables", |v| {
                let table = json!({"schema":"app","table":"version","column":"at"});
                v["version_tables"] = json!([table, table])
            }),
            ("sql-source.version-tables", |v| {
                let table = |at| json!({"schema":"app","table":at,"column":"at"});
                v["version_tables"] = ["a", "b", "c", "d", "e"].map(table).to_vec().into()
            }),
            ("sql-source.baseline-file", |v| {
                v["baseline"] = baseline();
                v["baseline"]["file"] = json!("");
            }),
            ("sql-source.baseline-version", |v| {
                v["baseline"] = baseline();
                v["baseline"]["version"] = json!("+1");
            }),
            ("sql-source.baseline-version", |v| {
                v["baseline"] = baseline();
                v["baseline"]["version"] = json!("9223372036854775808");
            }),
            ("sql-source.baseline-history", |v| {
                v["baseline"] = baseline();
                v["baseline"]["history"] = json!({"type":"sqlx"});
            }),
            ("sql-source.baseline-history", |v| {
                v["source_id"] = json!("sqlx");
                v["baseline"] = baseline();
            }),
            ("shape", |v| v["baseline"] = json!({"file":"b.sql"})),
            ("sql-source.kind", |v| v["kind"] = json!("other")),
            ("sql-source.format-revision", |v| {
                v["format_revision"] = json!(2)
            }),
            ("sql-source.source-id", |v| v["source_id"] = json!("App")),
            ("sql-source.directory", |v| v["directory"] = json!("")),
            ("sql-source.value-name", |v| {
                v["values"] = json!({"a.b":{"type":"text","value":"x"}})
            }),
            ("sql-source.value", |v| {
                v["values"] = json!({"a":{"type":"identifier","value":"my schema"}})
            }),
            ("sql-source.value", |v| {
                v["values"] = json!({"a":{"type":"text","value":"it's"}})
            }),
            ("sql-source.record-columns", |v| {
                v["format"] = json!("tern");
                v["record"]["columns"] = json!({"at":{"type":"applied_at"}})
            }),
            (
                "sql-source.record-columns",
                |v| {
                    v["record"]["columns"]["sum"] =
                        json!({"type":"checksum","of":"file","algorithm":"sha256","encoding":"hex"})
                },
            ),
            ("sql-source.lock", |v| v["lock"] = json!("0x1")),
            ("sql-source.search-path", |v| v["search_path"] = json!([])),
            ("sql-source.search-path", |v| {
                v["search_path"] = json!(["app", "app"])
            }),
            ("sql-source.search-path", |v| {
                v["search_path"] = json!(["$user"])
            }),
            ("shape", |v| v["lock"] = json!(9628173550095224_i64)),
            ("shape", |v| {
                v["record"] = json!({"type":"advance","column":"v"})
            }),
            ("shape", |v| v["unknown"] = json!(1)),
        ];
        for (code, change) in broken {
            assert_eq!(source(change).unwrap_err(), code);
        }
    }
}
