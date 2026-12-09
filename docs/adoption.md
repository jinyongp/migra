# Import existing migration history

An adoption plan (`migra plan create --adopt-existing`) fixes the business schema of a database that already has tables. It can also fix the migration history that another tool kept, so `plan show` and `status --live` report what that tool had applied. Migra does not run or replay that history. It keeps it as evidence beside the adopted baseline.

Two inputs describe history. Both can be repeated, up to 16 files each, and both work on PostgreSQL, SQLite and D1:

- `--history-manifest <path>`: a JSON file that you write. Use it when the old tool's history is not in the database, or when you want to record it as you understand it.
- `--history-table-map <path>`: a JSON file that names a history table in the database and how to read its columns. Planning reads that table and fixes its definition and rows.

In a `plan create --input` request, put the paths in `body.intent.history_manifests` and `body.intent.history_table_maps`. Paths are relative to the project root. Planning captures each file in the project's source snapshot, so later edits never change the plan. Each file is at most 4 MiB.

Every source has a `source_id`. Source IDs must be unique across all manifests and table maps of one plan.

## Get the target values

A manifest names the target it describes. Read the values from `migra inspect`:

```sh
migra inspect --target "$target_id" --scope "$scope_id" --graph "$graph_id" --output json
```

Use `project_id`, `physical_target_id`, `scope_id` and `graph_id` from `data.selection.selection`. The physical target ID is observed from the database itself, so a manifest written for another database is refused.

## Write a history manifest

```json
{
  "kind": "migra.external_history_manifest",
  "format_revision": 1,
  "target": {
    "project_id": "orders",
    "physical_target_id": "postgresql:6f1c…",
    "scope_id": "orders-db",
    "graph_id": "orders"
  },
  "sources": [
    {
      "source_id": "legacy",
      "source_type": "operator.sql",
      "source_format_revision": 1,
      "history": {
        "type": "entries",
        "entries": [
          {"record_key": ["0001"], "revision": ["0001"], "state": "applied",
           "ordinal": "1", "recorded_at": "2024-01-02T03:04:05Z",
           "checksum": {"algorithm": "sha256", "scope": "file_bytes", "value": "00ff"}},
          {"record_key": ["0002"], "revision": ["0002"], "state": "rolled_back"}
        ]
      }
    },
    {
      "source_id": "snapshot",
      "source_type": "operator.checkpoint",
      "source_format_revision": 1,
      "history": {"type": "checkpoint", "heads": [["v3"]]}
    }
  ]
}
```

`history` is one of two layouts:

- `entries`: one entry per migration. `record_key` and `revision` are arrays of strings so composite keys fit. `state` is `applied`, `marked_applied`, `failed`, `rolled_back`, `pending`, `in_progress` or `unknown`. `parents`, `ordinal` (a signed 64-bit decimal string), `recorded_at` (RFC 3339), `source_status` (the tool's own wording) and `checksum` (`algorithm`, `scope` of `file_bytes` or `source_native`, `value`) are optional.
- `checkpoint`: only the current heads, as arrays of revision strings, and an optional `dirty` flag.

Unknown fields and duplicate keys are refused (`migra.adoption.history_input_invalid`); the diagnostic names the file and the JSON position, never the content.

Planning stops with `migra.adoption.history_incomplete` while any entry is `failed` or `in_progress`, or a checkpoint is `dirty: true`. Find out what happened to that migration, record the entry as `rolled_back` or `marked_applied` (or clear `dirty`), and plan again.

## Map an existing history table

```json
{
  "kind": "migra.external_history_table_map",
  "format_revision": 1,
  "source_id": "migrate",
  "table": {"schema": "legacy", "name": "schema_migrations"},
  "layout": "checkpoint",
  "columns": {"key": ["version"], "dirty": "dirty"}
}
```

The source type is `mapped.table`. `layout: entries` reads one entry per row; `layout: checkpoint` reads the keys as heads. In `columns`:

- `key` lists the columns that identify a row. Keys must be unique and non-null.
- `revision` lists the revision columns; without it the key is the revision.
- `state` names a text column. When it is mapped, `states` maps each value the column holds to one of the states above, for example `{"ok": "applied", "bad": "failed"}`. A value missing from `states` is refused. Without a state column, entries are `unknown`.
- `ordinal` names an integer column, `recorded_at` an RFC 3339 text column.
- `checksum` is `{column, algorithm, scope, encoding}` with `encoding` `text` or `blob`.
- `dirty` (checkpoint only) names a boolean column on PostgreSQL or an integer 0/1 column on SQLite and D1.

Keys and revisions can be integer or text columns. Migra reads only the mapped columns, and at most 10,000 rows per table. The same incomplete-entry rule as for manifests applies to mapped rows.

On SQLite and D1 the table is in `main`; leave `schema` out or set it to `main`. On PostgreSQL, `schema` can be left out only when the scope registers exactly one schema. A table outside the registered schemas needs the external history policy described in [PostgreSQL](postgresql.md#read-history-tables-outside-the-scope).

## What the plan fixes and apply checks

A mapped table leaves the business schema, together with the objects attached to it: indexes and triggers, and on PostgreSQL also constraints, row security policies and owned sequences. Its definition and rows are fixed in the history evidence instead. On PostgreSQL the definition is the mapped columns with their types and `NOT NULL`, and the row security settings; attached objects are not compared. On SQLite and D1 it is the stored `CREATE TABLE` text with the attached indexes and triggers. Apply compares the business schema, each mapped table's definition and its rows again, first before a run starts and then inside the transaction that creates Migra's authority. Any change, such as a row the old tool wrote after planning, stops apply with `adoption.schema-drift` and writes nothing; create a new plan. Keep the old tool stopped until apply returns, as described for [PostgreSQL](postgresql.md#stop-schema-changes-while-adopting) and [SQLite and D1](sqlite-d1.md).

## Read imported history

`migra plan show` and `migra status --live` include `external_history`:

```json
{
  "format_revision": 1,
  "schema_state": "current",
  "sources": [
    {"source_id": "migrate", "source_type": "mapped.table", "source_format_revision": 1,
     "provenance": "live_ledger", "layout": "checkpoint", "heads": [["3"]],
     "table": {"schema": "legacy", "table": "schema_migrations"}, "state": "current",
     "evidence_ref": {"kind": "migra.data", "…": "…"}}
  ]
}
```

- `schema_state` is `current` while the business schema matches the adopted baseline (or the last Migra change), `drift` when it differs, and `unknown` when Migra cannot tell. `plan show` reports the value at planning.
- Each source reports `entry_count` (entries) or `heads` (checkpoint). `provenance` is `operator_manifest` for a manifest and `live_ledger` for a mapped table.
- A manifest source is `archived`. A mapped table is `current` while its definition and rows are unchanged, `external_advance` when the old tool only added rows, `ledger_drift` when a fixed row or the table definition changed or the table is gone, and `unknown` when it could not be read.

## Protection after adoption

A mapped table belongs to the tool that wrote it. A forward plan whose operation creates or changes that table stops with `plan.ledger-protected`. Migra never writes compatible records into it.
