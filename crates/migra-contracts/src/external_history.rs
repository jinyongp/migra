//! Operator-supplied external history: the common manifest and the table
//! mapping that reads an existing ledger table into the same common form.
//!
//! Both documents are parsed with [`crate::codec::parse_json`], which rejects
//! duplicate keys, and decoded into these types, which reject unknown fields.
//! [`ExternalHistoryManifest::validate`] and [`TableMap::validate`] check the
//! rules that types alone cannot express.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MANIFEST_KIND: &str = "migra.external_history_manifest";
pub const TABLE_MAP_KIND: &str = "migra.external_history_table_map";
/// Fixed source type of a table mapping.
pub const MAPPED_TABLE: &str = "mapped.table";
/// Source ID and type of the built-in SQLx 0.8.6 history reader.
pub const SQLX: &str = "sqlx";
/// Source type of the built-in Wrangler 4.147.0 D1 history reader.
pub const WRANGLER_D1: &str = "wrangler.d1";
/// Revision of the common history produced from both documents.
pub const NORMALIZATION_REVISION: u32 = 1;
pub const MAX_SOURCES: usize = 16;
pub const MAX_ENTRIES: usize = 10_000;
const MAX_KEY_PARTS: usize = 8;
const MAX_TEXT: usize = 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalHistoryManifest {
    pub kind: String,
    pub format_revision: u32,
    pub target: ManifestTarget,
    pub sources: Vec<ManifestSource>,
}

/// Values from `migra inspect --output json` (`data.selection.selection`) and
/// the physical identity observed for the registered target.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestTarget {
    pub project_id: String,
    pub physical_target_id: String,
    pub scope_id: String,
    pub graph_id: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSource {
    pub source_id: String,
    pub source_type: String,
    pub source_format_revision: u32,
    pub history: History,
}

/// The common history. Keys sort only for a stable presentation; order comes
/// from `ordinal` and `parents` when the source provides them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum History {
    Entries {
        entries: Vec<Entry>,
    },
    Checkpoint {
        heads: Vec<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dirty: Option<bool>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub record_key: Vec<String>,
    pub revision: Vec<String>,
    pub state: EntryState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parents: Option<Vec<Vec<String>>>,
    /// Signed 64-bit decimal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<String>,
    /// RFC 3339.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<String>,
    /// The source's own status text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<Checksum>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    Applied,
    MarkedApplied,
    Failed,
    RolledBack,
    Pending,
    InProgress,
    Unknown,
}

impl EntryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::MarkedApplied => "marked_applied",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Unknown => "unknown",
        }
    }

    /// States that hold a baseline until the operator records the outcome.
    pub fn incomplete(self) -> bool {
        matches!(self, Self::Failed | Self::InProgress)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checksum {
    pub algorithm: String,
    pub scope: ChecksumScope,
    pub value: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumScope {
    FileBytes,
    SourceNative,
}

/// A rule the document breaks, with the JSON pointer of the offending value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Violation {
    pub code: &'static str,
    pub pointer: String,
}

pub(crate) fn violation(code: &'static str, pointer: impl Into<String>) -> Violation {
    Violation {
        code,
        pointer: pointer.into(),
    }
}

pub(crate) fn text(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TEXT && !value.contains('\0')
}

fn key(parts: &[String]) -> bool {
    !parts.is_empty() && parts.len() <= MAX_KEY_PARTS && parts.iter().all(|part| text(part))
}

/// Source IDs and source types share the registry name syntax.
pub fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

pub fn ordinal(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && value != "-0"
        && value.parse::<i64>().is_ok()
}

/// RFC 3339 date-time with a mandatory offset.
pub fn timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|part| part.iter().all(u8::is_ascii_digit))
    };
    if bytes.len() < 20
        || !digits(0..4)
        || bytes[4] != b'-'
        || !digits(5..7)
        || bytes[7] != b'-'
        || !digits(8..10)
        || !matches!(bytes[10], b'T' | b't')
        || !digits(11..13)
        || bytes[13] != b':'
        || !digits(14..16)
        || bytes[16] != b':'
        || !digits(17..19)
    {
        return false;
    }
    let number = |range: std::ops::Range<usize>| value[range].parse::<u32>().unwrap_or(99);
    let (month, day, hour, minute, second) = (
        number(5..7),
        number(8..10),
        number(11..13),
        number(14..16),
        number(17..19),
    );
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return false;
    }
    let mut rest = &value[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(fraction.len());
        if end == 0 {
            return false;
        }
        rest = &fraction[end..];
    }
    match rest.as_bytes() {
        [b'Z' | b'z'] => true,
        [sign, h1, h2, b':', m1, m2]
            if matches!(sign, b'+' | b'-')
                && [h1, h2, m1, m2].iter().all(|b| b.is_ascii_digit()) =>
        {
            rest[1..3].parse::<u32>().unwrap_or(99) <= 23
                && rest[4..6].parse::<u32>().unwrap_or(99) <= 59
        }
        _ => false,
    }
}

impl History {
    pub fn validate(&self, pointer: &str) -> Result<(), Violation> {
        match self {
            Self::Checkpoint { heads, .. } => {
                if heads.len() > MAX_ENTRIES {
                    return Err(violation("history.limit", format!("{pointer}/heads")));
                }
                let mut seen = BTreeSet::new();
                for (index, head) in heads.iter().enumerate() {
                    let at = format!("{pointer}/heads/{index}");
                    if !key(head) {
                        return Err(violation("history.key", at));
                    }
                    if !seen.insert(head) {
                        return Err(violation("history.duplicate-head", at));
                    }
                }
                Ok(())
            }
            Self::Entries { entries } => {
                if entries.len() > MAX_ENTRIES {
                    return Err(violation("history.limit", format!("{pointer}/entries")));
                }
                let mut keys = BTreeSet::new();
                let mut revisions = BTreeMap::new();
                for (index, entry) in entries.iter().enumerate() {
                    let at = format!("{pointer}/entries/{index}");
                    if !key(&entry.record_key) {
                        return Err(violation("history.key", format!("{at}/record_key")));
                    }
                    if !key(&entry.revision) {
                        return Err(violation("history.key", format!("{at}/revision")));
                    }
                    if !keys.insert(&entry.record_key) {
                        return Err(violation(
                            "history.duplicate-key",
                            format!("{at}/record_key"),
                        ));
                    }
                    revisions.entry(&entry.revision).or_insert(index);
                    if let Some(parents) = &entry.parents
                        && (parents.len() > MAX_ENTRIES || !parents.iter().all(|p| key(p)))
                    {
                        return Err(violation("history.key", format!("{at}/parents")));
                    }
                    if entry
                        .ordinal
                        .as_deref()
                        .is_some_and(|value| !ordinal(value))
                    {
                        return Err(violation("history.ordinal", format!("{at}/ordinal")));
                    }
                    if entry
                        .recorded_at
                        .as_deref()
                        .is_some_and(|value| !timestamp(value))
                    {
                        return Err(violation(
                            "history.recorded-at",
                            format!("{at}/recorded_at"),
                        ));
                    }
                    if entry
                        .source_status
                        .as_deref()
                        .is_some_and(|value| !text(value))
                    {
                        return Err(violation("history.text", format!("{at}/source_status")));
                    }
                    if let Some(checksum) = &entry.checksum
                        && (!text(&checksum.algorithm) || !text(&checksum.value))
                    {
                        return Err(violation("history.checksum", format!("{at}/checksum")));
                    }
                }
                // Parents name revisions; a cycle among the provided ones is
                // refused. Parents absent from the file stay unknown.
                let edges: Vec<Vec<usize>> = entries
                    .iter()
                    .map(|entry| {
                        entry
                            .parents
                            .iter()
                            .flatten()
                            .filter_map(|parent| revisions.get(parent).copied())
                            .collect()
                    })
                    .collect();
                if let Some(index) = cycle(&edges) {
                    return Err(violation(
                        "history.parent-cycle",
                        format!("{pointer}/entries/{index}/parents"),
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn entry_count(&self) -> usize {
        match self {
            Self::Entries { entries } => entries.len(),
            Self::Checkpoint { heads, .. } => heads.len(),
        }
    }

    /// Entries or a dirty checkpoint that must be resolved before a baseline:
    /// `(pointer inside this history, state)`. The pointer names the entry
    /// holding the `record_key`, so diagnostics never copy file contents.
    pub fn incomplete(&self) -> Vec<(String, &'static str)> {
        match self {
            Self::Entries { entries } => entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.state.incomplete())
                .map(|(index, entry)| (format!("/entries/{index}"), entry.state.as_str()))
                .collect(),
            Self::Checkpoint {
                dirty: Some(true), ..
            } => vec![("/dirty".into(), "dirty")],
            Self::Checkpoint { .. } => vec![],
        }
    }
}

/// First node on a cycle, if any.
fn cycle(edges: &[Vec<usize>]) -> Option<usize> {
    // 0 unvisited, 1 on the stack, 2 done. Iterative to bound the stack.
    let mut state = vec![0u8; edges.len()];
    for start in 0..edges.len() {
        if state[start] != 0 {
            continue;
        }
        let mut stack = vec![(start, 0usize)];
        state[start] = 1;
        while let Some((node, next)) = stack.last_mut() {
            if let Some(&child) = edges[*node].get(*next) {
                *next += 1;
                match state[child] {
                    0 => {
                        state[child] = 1;
                        stack.push((child, 0));
                    }
                    1 => return Some(child),
                    _ => {}
                }
            } else {
                state[*node] = 2;
                stack.pop();
            }
        }
    }
    None
}

impl ExternalHistoryManifest {
    pub fn validate(&self) -> Result<(), Violation> {
        if self.kind != MANIFEST_KIND {
            return Err(violation("history.kind", "/kind"));
        }
        if self.format_revision != 1 {
            return Err(violation("history.format-revision", "/format_revision"));
        }
        let target = &self.target;
        for (field, value) in [
            ("project_id", &target.project_id),
            ("physical_target_id", &target.physical_target_id),
            ("scope_id", &target.scope_id),
            ("graph_id", &target.graph_id),
        ] {
            if !text(value) {
                return Err(violation("history.target", format!("/target/{field}")));
            }
        }
        if self.sources.is_empty() || self.sources.len() > MAX_SOURCES {
            return Err(violation("history.sources", "/sources"));
        }
        let mut ids = BTreeSet::new();
        for (index, source) in self.sources.iter().enumerate() {
            let at = format!("/sources/{index}");
            if !name(&source.source_id) {
                return Err(violation("history.source-id", format!("{at}/source_id")));
            }
            if !ids.insert(&source.source_id) {
                return Err(violation("history.source-id", format!("{at}/source_id")));
            }
            if !name(&source.source_type) {
                return Err(violation(
                    "history.source-type",
                    format!("{at}/source_type"),
                ));
            }
            if source.source_format_revision == 0 {
                return Err(violation(
                    "history.format-revision",
                    format!("{at}/source_format_revision"),
                ));
            }
            source.history.validate(&format!("{at}/history"))?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TableMap {
    pub kind: String,
    pub format_revision: u32,
    pub source_id: String,
    pub table: MappedTable,
    pub layout: Layout,
    pub columns: MappedColumns,
    /// Source value to common state; required exactly when `columns.state`
    /// is mapped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub states: Option<BTreeMap<String, EntryState>>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MappedTable {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    pub name: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Layout {
    Entries,
    Checkpoint,
}

impl Layout {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Entries => "entries",
            Self::Checkpoint => "checkpoint",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MappedColumns {
    pub key: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordinal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<ChecksumColumn>,
    /// Checkpoint layout only: boolean, or SQLite integer 0/1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChecksumColumn {
    pub column: String,
    pub algorithm: String,
    pub scope: ChecksumScope,
    pub encoding: ChecksumEncoding,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChecksumEncoding {
    Text,
    Blob,
}

pub(crate) fn identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 63 && !value.contains('\0')
}

impl TableMap {
    pub fn validate(&self) -> Result<(), Violation> {
        if self.kind != TABLE_MAP_KIND {
            return Err(violation("history.kind", "/kind"));
        }
        if self.format_revision != 1 {
            return Err(violation("history.format-revision", "/format_revision"));
        }
        if !name(&self.source_id) {
            return Err(violation("history.source-id", "/source_id"));
        }
        if !identifier(&self.table.name) {
            return Err(violation("history.table", "/table/name"));
        }
        if self.table.schema.as_deref().is_some_and(|s| !identifier(s)) {
            return Err(violation("history.table", "/table/schema"));
        }
        let columns = &self.columns;
        if columns.key.is_empty()
            || columns.key.len() > MAX_KEY_PARTS
            || !columns.key.iter().all(|c| identifier(c))
        {
            return Err(violation("history.column", "/columns/key"));
        }
        let entries_only = [
            ("revision", columns.revision.is_some()),
            ("state", columns.state.is_some()),
            ("ordinal", columns.ordinal.is_some()),
            ("recorded_at", columns.recorded_at.is_some()),
            ("checksum", columns.checksum.is_some()),
        ];
        match self.layout {
            Layout::Entries => {
                if columns.dirty.is_some() {
                    return Err(violation("history.layout", "/columns/dirty"));
                }
            }
            Layout::Checkpoint => {
                if let Some((field, _)) = entries_only.iter().find(|(_, set)| *set) {
                    return Err(violation("history.layout", format!("/columns/{field}")));
                }
            }
        }
        if let Some(revision) = &columns.revision
            && (revision.is_empty()
                || revision.len() > MAX_KEY_PARTS
                || !revision.iter().all(|c| identifier(c)))
        {
            return Err(violation("history.column", "/columns/revision"));
        }
        for (field, value) in [
            ("state", &columns.state),
            ("ordinal", &columns.ordinal),
            ("recorded_at", &columns.recorded_at),
            ("dirty", &columns.dirty),
        ] {
            if value.as_deref().is_some_and(|c| !identifier(c)) {
                return Err(violation("history.column", format!("/columns/{field}")));
            }
        }
        if let Some(checksum) = &columns.checksum
            && (!identifier(&checksum.column) || !text(&checksum.algorithm))
        {
            return Err(violation("history.column", "/columns/checksum"));
        }
        match (&columns.state, &self.states) {
            (Some(_), Some(states))
                if !states.is_empty()
                    && states.len() <= 64
                    && states.keys().all(|value| text(value)) => {}
            (None, None) => {}
            _ => return Err(violation("history.states", "/states")),
        }
        // Each table column is read once with one meaning.
        let mut used = BTreeSet::new();
        let mapped = columns
            .key
            .iter()
            .chain(
                columns
                    .revision
                    .iter()
                    .flatten()
                    .filter(|c| !columns.key.contains(c)),
            )
            .chain(columns.state.iter())
            .chain(columns.ordinal.iter())
            .chain(columns.recorded_at.iter())
            .chain(columns.checksum.iter().map(|c| &c.column))
            .chain(columns.dirty.iter());
        for column in mapped {
            if !used.insert(column) {
                return Err(violation("history.column", "/columns"));
            }
        }
        Ok(())
    }

    /// Columns to read, in mapping order and without repeats.
    pub fn read_columns(&self) -> Vec<String> {
        let columns = &self.columns;
        let mut out: Vec<String> = vec![];
        for column in columns
            .key
            .iter()
            .chain(columns.revision.iter().flatten())
            .chain(columns.state.iter())
            .chain(columns.ordinal.iter())
            .chain(columns.recorded_at.iter())
            .chain(columns.checksum.iter().map(|c| &c.column))
            .chain(columns.dirty.iter())
        {
            if !out.contains(column) {
                out.push(column.clone());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn manifest(history: serde_json::Value) -> ExternalHistoryManifest {
        serde_json::from_value(json!({
            "kind": MANIFEST_KIND, "format_revision": 1,
            "target": {"project_id":"p","physical_target_id":"t","scope_id":"s","graph_id":"g"},
            "sources": [{"source_id":"app","source_type":"custom.files","source_format_revision":1,"history":history}]
        }))
        .unwrap()
    }

    #[test]
    fn entries_keep_composite_keys_and_unknown_order() {
        let ok = manifest(json!({"type":"entries","entries":[
            {"record_key":["001","a"],"revision":["001"],"state":"applied","ordinal":"-3","recorded_at":"2026-01-02T03:04:05.5+09:00"},
            {"record_key":["002","a"],"revision":["002"],"state":"pending","parents":[["001"],["000"]]}
        ]}));
        assert_eq!(ok.validate(), Ok(()));
        assert!(ok.sources[0].history.incomplete().is_empty());
        let duplicate = manifest(json!({"type":"entries","entries":[
            {"record_key":["1"],"revision":["1"],"state":"applied"},
            {"record_key":["1"],"revision":["2"],"state":"applied"}
        ]}));
        assert_eq!(
            duplicate.validate().unwrap_err().code,
            "history.duplicate-key"
        );
        let cycle = manifest(json!({"type":"entries","entries":[
            {"record_key":["1"],"revision":["1"],"state":"applied","parents":[["2"]]},
            {"record_key":["2"],"revision":["2"],"state":"applied","parents":[["1"]]}
        ]}));
        assert_eq!(cycle.validate().unwrap_err().code, "history.parent-cycle");
        for (field, value, code) in [
            ("ordinal", json!("01"), "history.ordinal"),
            ("ordinal", json!("9223372036854775808"), "history.ordinal"),
            (
                "recorded_at",
                json!("2026-01-02 03:04:05"),
                "history.recorded-at",
            ),
        ] {
            let mut entry = json!({"record_key":["1"],"revision":["1"],"state":"applied"});
            entry[field] = value;
            let bad = manifest(json!({"type":"entries","entries":[entry]}));
            assert_eq!(bad.validate().unwrap_err().code, code);
        }
    }

    #[test]
    fn incomplete_entries_and_dirty_checkpoints_are_named() {
        let held = manifest(json!({"type":"entries","entries":[
            {"record_key":["1"],"revision":["1"],"state":"failed"},
            {"record_key":["2"],"revision":["2"],"state":"in_progress"},
            {"record_key":["3"],"revision":["3"],"state":"rolled_back"}
        ]}));
        assert_eq!(
            held.sources[0].history.incomplete(),
            [
                ("/entries/0".to_owned(), "failed"),
                ("/entries/1".to_owned(), "in_progress")
            ]
        );
        let dirty = manifest(json!({"type":"checkpoint","heads":[["7"]],"dirty":true}));
        assert_eq!(
            dirty.sources[0].history.incomplete(),
            [("/dirty".to_owned(), "dirty")]
        );
        let twice = manifest(json!({"type":"checkpoint","heads":[["7"],["7"]]}));
        assert_eq!(twice.validate().unwrap_err().code, "history.duplicate-head");
    }

    #[test]
    fn unknown_fields_and_states_are_refused() {
        let extra = serde_json::from_value::<ExternalHistoryManifest>(json!({
            "kind": MANIFEST_KIND, "format_revision": 1, "extra": true,
            "target": {"project_id":"p","physical_target_id":"t","scope_id":"s","graph_id":"g"},
            "sources": []
        }));
        assert!(extra.is_err());
        let state = serde_json::from_value::<Entry>(
            json!({"record_key":["1"],"revision":["1"],"state":"done"}),
        );
        assert!(state.is_err());
    }

    fn map(value: serde_json::Value) -> TableMap {
        let mut base = json!({"kind":TABLE_MAP_KIND,"format_revision":1,"source_id":"app",
            "table":{"name":"history"},"layout":"entries","columns":{"key":["id"]}});
        for (field, item) in value.as_object().unwrap() {
            base[field] = item.clone();
        }
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn table_maps_check_layout_states_and_columns() {
        assert_eq!(map(json!({})).validate(), Ok(()));
        let mapped = map(json!({"columns":{"key":["id"],"state":"status","checksum":
            {"column":"sum","algorithm":"sha256","scope":"file_bytes","encoding":"blob"}},
            "states":{"ok":"applied","bad":"failed"}}));
        assert_eq!(mapped.validate(), Ok(()));
        assert_eq!(mapped.read_columns(), ["id", "status", "sum"]);
        assert_eq!(
            map(json!({"columns":{"key":["id"],"state":"status"}}))
                .validate()
                .unwrap_err()
                .code,
            "history.states"
        );
        assert_eq!(
            map(json!({"layout":"checkpoint","columns":{"key":["id"],"ordinal":"n"}}))
                .validate()
                .unwrap_err()
                .code,
            "history.layout"
        );
        assert_eq!(
            map(json!({"columns":{"key":["id"],"ordinal":"id"}}))
                .validate()
                .unwrap_err()
                .code,
            "history.column"
        );
        assert_eq!(
            map(json!({"layout":"checkpoint","columns":{"key":["v"],"dirty":"d"}})).validate(),
            Ok(())
        );
    }

    #[test]
    fn timestamps_follow_rfc3339() {
        for good in ["2026-12-09T01:02:03Z", "2026-12-09t01:02:03.123456-07:30"] {
            assert!(timestamp(good), "{good}");
        }
        for bad in [
            "2026-13-09T01:02:03Z",
            "2026-12-09T01:02:03",
            "2026-12-09T01:02:03.Z",
        ] {
            assert!(!timestamp(bad), "{bad}");
        }
    }
}
