# Import existing migration history

An adoption plan (`migra plan create --adopt-existing`) fixes the business schema of a database that already has tables. It can also fix the migration history that another tool kept, so `plan show` and `status --live` report what that tool had applied. Migra does not run or replay that history. It keeps it as evidence beside the adopted baseline.

Two inputs describe history, and built-in readers cover SQLx ([Read a SQLx ledger](#read-a-sqlx-ledger)) and Wrangler on D1 ([Read a Wrangler D1 ledger](#read-a-wrangler-d1-ledger)). Both inputs can be repeated, up to 16 files each, and both work on PostgreSQL, SQLite and D1:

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
- `checksum` is `{column, algorithm, scope, encoding}`, for example `{"column": "digest", "algorithm": "sha256", "scope": "file_bytes", "encoding": "text"}`. `scope` is `file_bytes` for a checksum of the file as it is, or `source_native` for one that only the tool can compute. `encoding` is `text` or `blob`.
- `dirty` (checkpoint only) names a boolean column on PostgreSQL or an integer 0/1 column on SQLite and D1.

Keys and revisions can be integer or text columns. Migra reads only the mapped columns, and at most 10,000 rows per table. The same incomplete-entry rule as for manifests applies to mapped rows.

On SQLite and D1 the table is in `main`; leave `schema` out or set it to `main`. On PostgreSQL, `schema` can be left out only when the scope registers exactly one schema. A table outside the registered schemas needs the external history policy described in [PostgreSQL](postgresql.md#read-history-tables-outside-the-scope).

## Read a SQLx ledger

On PostgreSQL and on SQLite files (`sqlite-local-v2`), `--sqlx-history` reads the `_sqlx_migrations` table that SQLx 0.8.6 keeps. D1 does not support it.

```sh
migra plan create --adopt-existing --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --sqlx-history --sqlx-migrations-dir migrations
```

In a `plan create --input` request, set `body.intent.sqlx` to an object with the optional `schema` and `migrations_dir`, for example `{"sqlx": {"migrations_dir": "migrations"}}`. `--sqlx-schema` and `--sqlx-migrations-dir` are accepted only together with `--sqlx-history`.

SQLx creates `_sqlx_migrations` without a schema name, so the deployment connection's `search_path` decides where it is. On PostgreSQL, Migra reads it in `--sqlx-schema`, or in the scope's schema when the scope registers exactly one; with several registered schemas the option is required. If your application's `search_path` points to another schema, name that schema with `--sqlx-schema`; a schema outside the scope needs the [external history policy](postgresql.md#read-history-tables-outside-the-scope). On SQLite the table is in `main`.

The source is `sqlx` (`source_type: sqlx`). Each row becomes one entry: `version` is the key, the revision and the ordinal; `installed_on` becomes `recorded_at` in UTC (PostgreSQL keeps microseconds; SQLite's `YYYY-MM-DD HH:MM:SS` is read as UTC); `checksum` is the 48-byte SHA-384 of the file. The raw rows, `execution_time` included, are kept as evidence. SQLx writes `execution_time = -1` before its commit and the real time afterwards, so `-1` is an applied version. A row with `success = false` (or 0) is a dirty version: SQLx itself refuses `migrate run` while it exists, and planning stops with `migra.adoption.history_incomplete` naming `/body/intent/sqlx/versions/<version>`. Resolve it with SQLx and plan again.

With `--sqlx-migrations-dir`, Migra lists that project directory the way SQLx 0.8.6 does: only top-level files whose name splits at the first `_` into a 64-bit version and a rest ending in `.sql`. Subdirectories and other names are skipped; a name whose version part is not a 64-bit integer fails the whole directory, as in SQLx. Zero and negative versions are accepted. `<version>_<name>.sql` and `.up.sql` files are forward migrations; `.down.sql` files are ignored. Migra refuses before planning what SQLx would only notice later or would accept silently:

- two forward files with the same version (`version-repeated`);
- a file name that is not UTF-8 (`file-name-encoding`) or a file that is not UTF-8 text (`file-encoding`);
- a symbolic link whose target is absolute, outside the project root, or not a regular file (`file-link`). A link to a regular file inside the root is read at its target.

Each forward file is captured in the source snapshot (up to 1 MiB each, 500 files and 16 MiB in all; more files stop planning with `files-limit`) and hashed with SHA-384 over its exact bytes, without changing line endings. An applied version with no file stops planning with `file-missing`, and a version whose file hash differs from the ledger with `file-checksum`; both name `/body/intent/sqlx/migrations_dir/versions/<version>`. Forward files that the ledger does not list are recorded as `pending` entries. When the files match, the source reports `checksum_matched: true`. Without `--sqlx-migrations-dir` only the ledger is recorded.

After adoption, continue with typed Migra changes on this target, or on PostgreSQL with [the next SQL file](#apply-postgresql-sql-files); the SQLx ledger stays as evidence and is protected like a mapped table.

## Read a Wrangler D1 ledger

On a D1 target (`d1-rest-v2`), `--wrangler-config` and `--wrangler-binding` read the configuration, migration files and `d1_migrations` ledger that Wrangler 4.147.0 uses. Other profiles refuse them.

```sh
migra plan create --adopt-existing --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --wrangler-config app/wrangler.jsonc --wrangler-binding DB \
  [--wrangler-env production] [--wrangler-applied-manifest deploy.json]
```

In a `plan create --input` request, set `body.intent.wrangler` to `{"config_path", "binding", "env", "applied_manifest_path"}`; the last two are optional.

The configuration is `wrangler.toml`, `wrangler.json` or `wrangler.jsonc`, chosen by its extension. JSONC accepts comments and trailing commas; a property repeated in the same object is refused, where Wrangler would silently use the last one. With `--wrangler-env`, the binding comes from that environment's `d1_databases`; environments do not inherit the root list, as in Wrangler. Exactly one entry must have the binding name, and its `database_id` must be the registered D1 database. `account_id` is read from the environment, then the root; when it is set it must be the registered account. Register the target first with `migra init` and `migra target register`.

Files are found the way Wrangler 4.147.0 finds them:

- `migrations_dir` is relative to the configuration file (default `migrations`) and must stay inside the project root. The ledger is `migrations_table` (default `d1_migrations`).
- The default pattern is `<migrations_dir>/*.sql`. `migrations_pattern` is accepted only with an explicit `migrations_dir` and must start with `<migrations_dir>/` once both are normalized like POSIX paths (`./migrations/` is `migrations`; with `migrations_dir` `.` there is no prefix). Migra supports plain segments, `*` inside a segment and a whole-segment `**`; braces, extglobs, `?`, character sets, a leading `!` or `#`, and segments starting with `.` are refused. Files and directories whose name starts with `.` are skipped. A pattern that matches non-`.sql` files takes them too.
- A symbolic link the pattern could reach is refused, because Wrangler 4.147.0 does not list links.
- The order compares paths segment by segment. In each segment the leading decimal digits before the first `_` are its number (`0x1_d` is 0, `1e3_e` and `1.sql` are 1); numbered segments come first, by value. Equal numbers and unnumbered segments compare by UTF-16 code units, and a path that ends first comes first. A segment starting with white space or a sign, or a number of 2^53 or more, is refused because Wrangler would read it differently or imprecisely.

Each file is captured in the source snapshot (up to 1 MiB each, 500 files and 16 MiB in all; more files stop planning with `files-limit`) and hashed with SHA-256 over its exact bytes; it must be UTF-8 text. These totals apply only to this plan: files added after the adoption do not count. Refusals about one file name it by its position in this order, as `/body/intent/wrangler/migrations/<index>`.

The ledger must be exactly the table Wrangler creates — `id INTEGER PRIMARY KEY AUTOINCREMENT`, `name TEXT UNIQUE`, `applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL` — with no trigger and no other index. Its rows, in `id` order, must name exactly the first files of the order: a name with no file is refused with `file-missing`, one out of order with `file-order`. Each row becomes an applied entry (`ordinal` is the `id`, `recorded_at` is `applied_at` read as UTC) and every later file a `pending` entry. The rows and the ledger's `sqlite_sequence` value are kept in the evidence. The source is `wrangler` (`source_type: wrangler.d1`).

The applied files must lead to the live business schema. Without other evidence, Migra replays them in order on an empty SQLite shadow, with the ledger protected, and compares the result with the business schema of the target; a difference stops planning with `adoption.wrangler-schema`. A file the shadow refuses is named with `replay-refused`.

### Start an empty database

A D1 database with nothing in it is adopted the same way. It has no applied files, so every file of the binding is pending. When Wrangler's history table is not there either, applying the adoption creates it with the statement Wrangler 4.147.0 uses; `plan show` reports this as `creates_table: true`. The plan stops with `adoption.schema-drift` when anything was created in the database after planning. Then [run the files](#apply-pending-wrangler-files) from the first one. They need no deploy manifest, because nothing ran before them.

A `migrations_table` name that Migra or SQLite keeps for itself is refused with `ledger-name`.

### Deploy manifest

`--wrangler-applied-manifest` names a JSON file a reviewed deployment left:

```json
{
  "format_revision": 1,
  "account_id": "…",
  "database_id": "…",
  "source_revision": "0123456789abcdef0123456789abcdef01234567",
  "applied_migrations": [{"name": "0001_init.sql", "sha256": "…"}],
  "schema_ref": {"kind": "migra.data", "format_revision": 1, "digest": "sha256:…", "byte_length": "…"}
}
```

`source_revision` is the 40-digit Git commit the files were deployed from, and each `sha256` is 64 lowercase hex digits. The manifest must name the registered account and database and list exactly the applied run, in order, with the current bytes of each file; a different hash is `file-changed` for that file. With a matching manifest the binding is `matched` and the source reports `checksum_matched: true`; without one it is `observed_only`. A binding with no applied file is always `matched`.

`schema_ref` is optional. When files no longer replay, keep the business schema at deployment time instead:

```sh
migra inspect --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --wrangler-config app/wrangler.jsonc --wrangler-binding DB --output json
```

`data.adoption_schema_ref` names a snapshot of the target, scope, ledger, applied run and business schema. Put it in the manifest as `schema_ref`. Planning then compares the snapshot with the target, scope, ledger and applied run, and its schema with the live business schema, instead of replaying.

`plan show` reports `adoption.wrangler`: the `binding_ref` evidence, `approval` (`observed_only` or `matched`), `schema_basis` (`replayed` or `snapshot`, with `schema_ref`), the applied and pending counts, and `creates_table`.

### Apply pending Wrangler files

After an adoption with a Wrangler binding is applied, Migra can run the binding's pending files, under Wrangler's rules, and record each in Wrangler's ledger. Only `d1-rest-v2` declares this (`adoption.external_file` for `wrangler.d1` revision 1).

Name the next file to run it alone:

```sh
migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --wrangler-next 0002_orders.sql \
  [--wrangler-expected-sha256 "$sha256" --wrangler-mode maintenance] \
  [--wrangler-applied-manifest deploy.json] [--wrangler-allow-cascade order_items]
```

Or name the last file, and the plan takes every pending file up to it, at most 128:

```sh
migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --wrangler-through 0009_owner.sql
```

A release can name the last file it ships, and the same command brings each database there from wherever it is, also one that [started empty](#start-an-empty-database). When nothing is left, planning refuses the file with `file-applied`. Add `--wrangler-next 0002_orders.sql` to make sure that the range starts with that file.

All files of a plan run in one D1 batch, and either all are recorded or none, while Wrangler commits after each file. Each file is replayed and checked as if it ran alone: the `defer_foreign_keys` of one file does not reach into the next, and a file that leaves a foreign key violation stops the plan even when a later file would repair it. D1 takes one request of at most 2 MiB and 30 seconds. Planning names the first file that no longer fits (`file-range-limit`), so end the range before it and plan the rest afterwards.

In a `plan create --input` request, set `body.intent` to `{"type": "wrangler_forward", "name", "through", "expected_sha256", "mode", "applied_manifest_path", "allow_cascade"}`; only `name` or `through` is required. `plan show` reports the intent as `wrangler_forward`.

The plan checks the history it continues: the adoption's ledger rows, or the rows and schema the last applied file left.

- The files are found again with the binding's directory, pattern and ledger table. The earlier files must have the same names (`file-order`) and bytes (`file-changed`), and `name` must be the first pending file (`file-not-next`, or `file-not-pending` when none is left). Refusals name `/body/intent/name`, `/body/intent/through` or the file as `/body/intent/migrations/<index>`.
- `--wrangler-expected-sha256` and `--wrangler-mode` (`online` or `maintenance`) approve one file, so they are given together with `--wrangler-next` alone, or not at all. A different hash is `sha256-mismatch`. Without them, the plan fixes the hash it read and the mode `unspecified`.
- An `observed_only` binding needs a deploy manifest for the applied run before its first file. The manifest must match the ledger's names and the files' current hashes, as above; without one planning stops with `wrangler.approval-required`. The first plan records the approval, and once it is applied, later plans need no manifest.
- The live ledger rows must be the fixed ones (`wrangler.ledger-drift`), and the live business schema the fixed one (`adoption.schema-drift`).
- The files are replayed in order on an SQLite shadow of the fixed business schema, with every adopted ledger protected. A refused statement is named by the file's pointer: `file-encoding`, `file-nul`, `file-parameter`, `file-span`, `file-statement-kind`, `file-protected-name`, `file-denied`, `file-returns-rows`, `file-budget`, `file-engine` or `file-schema`. The shadow has none of the target's rows, so a constraint a file breaks is found when it is applied: D1 rolls the whole batch back (`apply.transaction-rejected`). `file-budget` means the file's statements ran past the replay's limit of about 20 million SQLite instructions. A string the file uses as a name in a trigger or view body counts as a name, so `'d1_migrations'` there is `file-protected-name`. Work SQLite does for a statement is allowed: keeping `sqlite_sequence` for `AUTOINCREMENT` tables, checking existing rows for `ADD COLUMN`, and reading `pragma_foreign_key_check` in a query. A file's own `PRAGMA` statements are limited to `foreign_keys` and `defer_foreign_keys`.

A `DROP TABLE` of a parent whose children declare `ON DELETE CASCADE`, `SET NULL` or `SET DEFAULT` would delete or change child rows. For each such child the batch checks that the file leaves the number of its rows unchanged (for `SET NULL` and `SET DEFAULT`, only rows whose key is not null or not the default); a different count rolls everything back. Triggers created and dropped inside the batch count only the rows the file changes, so the check never reads the child tables. To accept the change, name the child with `--wrangler-allow-cascade` (repeatable), which holds for all files of the plan. A name that is no child of any of them is `cascade-unknown`, and a counted child the file drops is `cascade-child-dropped`. `plan show` reports `external_file`: under `files` each file in order with its `name`, `sha256`, the new `ledger_id`, `statement_count` and each cascade pair with `allowed`. Its other fields are those of the last file, with `mode`, `approval`, `approval_recorded` and the business `schema_ref` that it leaves.

Apply sends one D1 batch, never split. It checks the Migra fence, the business schema, the ledger rows and their `sqlite_sequence` value. It then runs each file, with a foreign key check before each `PRAGMA defer_foreign_keys = OFF` and after the file. A check reads only the tables the plan names: those with a foreign key whose rows or definition the file may change, directly or through a `CASCADE`, `SET NULL` or `SET DEFAULT` action, or whose parent it may change. Tables the file leaves alone are not read, and a violation already in them is not reported. It inserts each file's ledger row with Wrangler's default `applied_at`, and checks that the earlier rows are unchanged and that only the planned `id`s and names were added. It compares the business schema and the ledger definition with the planned ones, and commits the Migra version and receipt in the same batch. One file that is over D1's limits stops planning with `wrangler.batch-limit`.

D1 reports a failed statement other than a constraint violation without a definite result, so such a run stays unknown. `migra run reconcile` records it as no effect when nothing was committed; it needs the write grant for that. Keep Wrangler from applying migrations to the database while Migra runs them.

## Apply PostgreSQL SQL files

After an adoption with a [table map](#map-an-existing-history-table) or the [SQLx reader](#read-a-sqlx-ledger), Migra can run the next SQL files of the earlier tool and record them in that tool's history table, so the tool can continue from there. A new installation can [start from one file](#start-a-new-installation-from-one-file) in place of the old ones. Only PostgreSQL supports this.

### Describe the files

```json
{
  "kind": "migra.sql_source",
  "format_revision": 1,
  "source_id": "app",
  "directory": "db/migrations",
  "format": "tern",
  "record": {"type": "advance"},
  "values": {"schema": {"type": "identifier", "value": "app"}}
}
```

- `source_id` is the adopted history the files continue.
- `directory` is relative to the project root. A file name starts with its version, as in `007_labels.sql`. A symbolic link is refused (`file-kind`).
- `format` is `plain` for files that are run whole, or `tern` for the part above tern's `---- create above / drop below ----` line.
- `values` fills `{{.name}}`. An `identifier` is a name that needs no quotes, and `text` cannot hold quotes, backslashes, `$` or control characters.
- `record` says how the history table is kept, for either `format`. It is `{"type": "advance"}` for a table with one row that holds the version, as tern itself keeps it. For a table with a row per file, also one that another program fills from `tern` files, it is `{"type": "insert", "columns": {…}}`, where each column is `version`, `file_name`, `applied_at`, `constant` with a `value`, or `checksum` with `of` (`file` or `rendered`), `algorithm` (`sha256` or `sha384`) and `encoding` (`hex` or `bytes`). Name the version or the file name, at most one checksum, and every column that is `NOT NULL` without a default (`record-column-missing`).
- `lock` is the session advisory lock the earlier tool takes, as a decimal number in quotes. `tern` files use tern's own unless you name another. SQLx 0.8.6 takes 1026731422 times the CRC-32 of the database name.
- `search_path` is where names without a schema are looked up. It starts with a registered schema and defaults to the registered schemas.
- `version_tables` names up to four [other tables that say the version](#keep-other-version-tables-in-step).

The database owner allows SQL files by naming their history table, along with the other permissions of the [connection policy](connection-policies.md):

```sh
migra target authorize --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --allow-apply --allow-sql-files public.schema_version
```

### Plan and apply one file

```sh
migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --sql-source sql.json --sql-next 007_labels.sql [--sql-timeout-seconds 900]
migra plan show "$plan_id"
migra apply --plan "$plan_id" --request-id labels-007
```

`plan show` prints the exact SQL. Later edits of the file do not change the plan. Planning needs the file to be the first one the history has not recorded (`file-not-next`), and compares files that are still there with the checksums the history kept (`file-changed`). It can do so when both `record` and the table map name the checksum column. A file whose text only the earlier tool can fill in is not compared. A file has at most 16 MiB and 65,536 statements, and one statement at most 1 MiB (`file-limit`).

Planning refuses statements that cannot run inside one transaction, or that no schema contains: `COPY`, psql commands, transaction control, `CREATE INDEX CONCURRENTLY` and the like, `LISTEN`, `DISCARD` and `DEALLOCATE`, making, renaming or dropping a schema, and changes to databases, subscriptions and servers. It refuses changes to roles (`file-role`) unless the owner [allows them](#let-files-change-roles). `CREATE SCHEMA IF NOT EXISTS` may stay for a schema that is there. The refusal names the statement and its line. An extension may be created, changed or dropped when it is in a registered schema, so name it: `CREATE EXTENSION citext WITH SCHEMA app`.

Apply runs the statements one at a time in one `READ COMMITTED` transaction, records the file in the history table and keeps Migra's receipt in the same commit. The file runs with the rights of the connection's role, which also needs the right to update the history table. Reading that table stays possible while the file runs. Everything is rolled back when:

- a statement fails (`migra.execution.sql_statement_failed` with the file, its number, line and SQLSTATE), or a deferred constraint or the history record does (`migra.execution.sql_step_failed`)
- a [check of your own](#check-the-data-around-a-file) does not return `true`
- the file writes a table or sequence outside the registered schemas (`write-outside-scope`, with its name) or changes a definition there (`definition-outside-scope`, with the catalog of the definition, such as `pg_catalog.pg_proc` for a function), also through a function, a trigger or a `DO` block. The database, an extension of another schema and, unless they are allowed, roles are outside too. `ALTER DEFAULT PRIVILEGES` without `IN SCHEMA` is not, because it decides the privileges of new objects in the registered schemas
- the file writes the history table itself, drops a registered schema, or leaves an object an adoption could not compare
- the schema or the history changed after planning (`changed-after-plan`)
- the earlier tool holds its lock, another Migra run is at work in the database, or another session writes the history table and does not finish within 5 seconds (`history-in-use`)
- the file runs longer than its time, 300 seconds unless `--sql-timeout-seconds` says otherwise, up to 3600 (`apply.sql-timeout`)
- the statements return about 128 MiB of rows and notices, or one of more than 1 MiB, or leave a schema too large to read (`apply.sql-output`)

The error never repeats the server's message, because that can contain row values. A plan runs once: after any of these, create a new plan with another request ID.

A file that runs cannot be stopped from outside. `migra run cancel` only keeps a run that has not started from starting. The other runs of the same runner wait for the file. An `apply --detach` that the busy runner does not confirm within 3 seconds exits with status 6, and its run stays queued: `migra request show "$request_id"` has its run ID. `migra run wait "$run_id" --until completed` waits 30 seconds, or up to 59 with `--wait-timeout 59s`, so repeat it for a longer file.

### Let files change roles

Roles belong to the whole server and not to one database, so SQL files may not touch them at first. The owner can allow it for the files of one graph:

```sh
migra target authorize --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --allow-apply --allow-sql-files public.schema_version --allow-roles
```

A file can then create, change, comment on and drop roles, grant one to another and give one its own settings, also inside a `DO` block. The connection's role needs PostgreSQL's right to do so, such as `CREATEROLE`. The changes are committed with the file or not at all. Settings for every role (`ALTER ROLE ALL`) stay refused.

Without `--allow-roles`, planning refuses a role statement in the file (`file-role`). Planning cannot see one inside a `DO` block or a function, so there the apply stops with `write-outside-scope`, names `pg_catalog.pg_authid` or `pg_catalog.pg_auth_members`, and leaves nothing behind.

Migra keeps the SQL it runs in its home and in the database, so never write a password into a file. Planning refuses a role statement that sets one (`file-role-password`), but does not look into a `DO` block. Create the role without a password and set it with another tool.

Migra does not compare roles. It does not notice when someone changes one outside of it.

When the file does not make every role it needs, or another database of the server has made it already, write the statement so that it works in both cases:

```sql
DO $$ BEGIN
  IF to_regrole('orders_reader') IS NULL THEN CREATE ROLE orders_reader NOLOGIN; END IF;
END $$;
```

### Apply several files at once

Name the last file to run, and the plan takes every file the history has not recorded up to it, at most 128 files and 16 MiB together (`file-range-limit`):

```sh
migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --sql-source sql.json --sql-through 009_owner.sql
```

A release can name the last file it ships, and the same command brings each database there from wherever it is. When nothing is left, because the history has recorded that file, planning refuses it with `file-applied`. Add `--sql-next 007_labels.sql` to make sure that the range starts with that file.

All of them run in one transaction and either all are recorded or none. Each file starts with the role's own settings, without the temporary tables of the file before, and sees that file's record in the history. The history table gets a record for each file, and Migra keeps one receipt for the plan. This differs from the earlier tool, which commits after each file:

- Planning refuses the whole range when one file cannot run inside a transaction. The refusal names that file by its version, as in `/directory/8`. Migra cannot run such a file on its own either: end the range before it and [go on with the earlier tool](#continue-with-the-next-file).
- A file cannot use an enum value that an earlier file of the range adds. PostgreSQL refuses it with SQLSTATE 55P04 and nothing is applied. End the range before that file.
- Locks last until the last file is done, and `--sql-timeout-seconds` covers all files together. For large tables or a busy database, apply one file at a time.

### Check the data around a file

Queries of your own can stop a file that meets or leaves the wrong data. Put them beside the SQL file or the baseline, with `.checks.toml` in place of `.sql`, as in `007_labels.checks.toml`. The earlier tool leaves that file alone.

```toml
[[checks]]
name = "keys-unique"
when = "before"
sql = """
SELECT NOT EXISTS (
  SELECT FROM orders GROUP BY external_key HAVING count(*) > 1
)
"""

[[checks]]
name = "labels-filled"
when = "after"
sql = "SELECT NOT EXISTS (SELECT FROM orders WHERE label IS NULL)"
```

- `name` has up to 64 letters, digits, `_`, `.` and `-`, and is used once in the file. A file has at most 32 checks.
- `when` is `before` the first statement of the file or `after` its last one, both in the transaction that runs the file.
- `sql` is one `SELECT` of up to 16 KiB, with or without `WITH`, that returns one row with one boolean. It uses the same `values` and `search_path` as the SQL file.

Only `true` lets the file through. Anything else rolls the whole plan back with `migra.execution.sql_check_failed`, which names the file, the check, `before` or `after`, and the reason: `false_result`, `null_result`, `result_shape` for another number of rows, columns or another type, `volatile_function`, or the SQLSTATE of a query the server refused.

A check cannot change anything. It runs read-only and is undone afterwards, so a query that writes or locks rows stops with SQLSTATE 25006. One that calls a volatile function such as `random()`, or a function that shares its name with one, is not run at all.

`plan show` prints every check with what it found under `planned`. Planning asks only the `before` checks of the first file, for a few seconds in all, and calls the others `deferred`. A plan is created even when a check `failed`. That result is only a preview: applying the plan asks every check again, and the time they take counts toward `--sql-timeout-seconds`.

- Checks take no locks. Another session can still add a wrong row after a check, so keep constraints for rules that always hold.
- An `after` check sees the data the file left, but not its temporary tables or settings.
- Migra looks for the exact file name. If a check is missing from `plan show`, look for a typing error in the name of its file.
- A volatile function behind a view, an operator, a cast or a column that is really a function, as in `orders.total`, is run. It cannot write to the database, but it can take a session lock or act outside the database.

### When the result is unknown

A lost connection or a process that ended early can leave a run without a result. Find the run by its request ID and look up what the database has:

```sh
migra request show labels-007 --output json
migra run reconcile "$run_id"
```

- `succeeded`: the file committed. The run now has its receipt, and the same `apply` command returns that receipt without running the file again.
- `unknown`, or `cancel_requested` after `migra run cancel`: the database has no record of the file, but the server may still be running it. Plan the file again and apply the new plan. Only one of the two can commit, and while the server is still at work on the first, the second stops with `history-in-use`.
- `failed`, or `cancelled` after `migra run cancel`: the file did not commit and never will, because Migra changed the database since then.

Until the run is settled, `migra status --live` reports the schema and the history as `unknown`. If Migra has already changed the database again, planning stops with `run-unresolved`; reconcile the run first. A run that still waits to start stops planning in the same way.

### Keep other version tables in step

Some installations say the version in a second table besides the history, for example for an application that compares it when it starts. Name such tables in `sql.json`:

```json
"version_tables": [{"schema": "app", "table": "release", "column": "version"}]
```

Each has one row, and its column holds the version as a number, in a numeric or a text column. After every file, Migra changes that column together with the history: to the version of the file, the version a file goes back to, or that of the baseline. A baseline can leave the table without a row; Migra then adds one, so its other columns need defaults. An application sees the new version in all of these tables at once.

The table lies in a registered schema (`version-table-outside-scope`) and is not the history itself (`version-table-history`). Like the history, only Migra may write it: a file that does is refused with `history-written-by-file`. Planning reads the row, and refuses:

- `version-table-differs`: the table does not hold exactly one row with the version of the last applied file, or 0 when there is none. Correct the row first.
- `version-table-missing`: there is no such table or column.
- `version-table-access`: it is not an ordinary table, or the connection cannot read and update it.

Tables can be added to this list or removed from it before any file.

### Continue with the next file

Plan the next file the same way. After a plan was applied, planning compares the database with what its last file left: the history table with the new record in it, and the business schema with its owners and privileges. When Migra changed the database or the scope in another way after the file, the plan fixes the schema as it is now.

- `history-drift`: the history table is not what Migra left. The earlier tool applied a file of its own, or a row was changed.
- `schema-drift`: something else changed the schema.
- `source-changed`: a later file has to use the `source_id`, `directory`, `format`, `record` and `values` of the last one. New names may be added to `values`, and `search_path`, `lock` and `version_tables` may change.

The earlier tool can go on after Migra's files at any time, and it finds the history the way it would have left it. This adoption then ends for SQL files: once that tool has applied a file, Migra plans no further one, because it did not see what the file did. Undo the difference, or keep to the earlier tool.

### Go back to an earlier version

This is for databases on which you test that an older release still works. In production, repair a mistake with a new file: going back deletes what the file added, along with the data written to it since.

A `tern` file can hold the SQL that undoes it, below the `---- create above / drop below ----` line. Name the version to go back to, and the plan takes every applied file above it, from the last one down, at most 128:

```sh
migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --sql-source sql.json --sql-down-to 7
migra plan show "$plan_id"
migra apply --plan "$plan_id" --request-id down-to-7 --allow-data-loss
```

Read all of the SQL in `plan show`. Migra does not judge what it deletes, so every such plan needs `--allow-data-loss`. Without the option nothing starts (`apply.allow-data-loss`) and the plan can still be used. `plan show` also names the run that applied each file.

The SQL runs under the same rules as going forward, in one transaction, and the history table goes back in the same commit: its one version is set to the earlier one, or the rows of the undone files are deleted. Files with a `.checks.toml` are undone without asking their checks. Planning refuses everything when one of the files cannot be undone:

- `down-beyond-origin`: Migra did not apply all of these files. It goes back no further than the version it adopted, or that of the baseline.
- `down-target`: the version is not one the history had below its current one.
- `file-missing`, `file-changed`: the file is gone or is not the one that was applied. Restore it.
- `file-no-down`: there is no SQL below the line.
- `down-format`: `plain` files have no such part.

Migra keeps the earlier receipts and adds one for going back. The files are pending again, and may be changed before you plan and apply them as the next files.

### Start a new installation from one file

A new database does not have to run every old file. Add a baseline to `sql.json`, one file that stands for every version up to its own. Existing installations keep using the same document and ignore it:

```json
"baseline": {
  "file": "db/baseline.sql",
  "version": "100",
  "history": {"type": "table_map", "path": "history.json"}
}
```

- `file` is relative to the project root and is read like the other files, with the same limits: `{{.name}}` is filled in, and with `tern` only the part above the line runs. When `record` holds a `file_name` but no `version`, the file's own name has to start with the version. The file may lie in `directory`; it is never one of the next files there.
- `version` is what the history table will hold.
- `history` names that table: the [table map](#map-an-existing-history-table) the existing installations were adopted with, or `{"type": "sqlx"}` for SQLx's.

Make the file from an up-to-date database:

```sh
pg_dump --schema-only --schema=app --extension='*' --file=db/baseline.sql "$database_url"
```

Delete its `CREATE SCHEMA` line; planning refuses it (`file-schema`). Migra skips the `\restrict` and `\unrestrict` lines.

Prepare the new database. Neither the dump nor Migra creates these:

1. The registered schemas, with nothing in them but what extensions made. The file can create an extension of these schemas when the connection's role may do so. Create the others yourself and delete their lines. A history table outside the registered schemas is refused (`history-outside-scope`); `tern` takes another place in `version_table`.
2. Every role the file names and does not make itself. Without one, its `GRANT` fails and nothing is applied. A dump of one database holds no `CREATE ROLE`. Add those lines at its start, or make the roles yourself.
3. A [connection policy](postgresql.md#authorize-the-connection) with `--allow-initialize`, `--allow-apply` and `--allow-sql-files`, and with [`--allow-roles`](#let-files-change-roles) when the file makes roles.
4. Migra's own history, created with an explicit baseline plan as in [Initialize and apply](sqlite-d1.md#initialize-and-apply).

```sh
migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --sql-source sql.json --sql-baseline
migra plan show "$plan_id"
migra apply --plan "$plan_id" --request-id baseline-100
```

The file runs under the same rules as any other, and it, the baseline's version in the history table and Migra's receipt are committed together or not at all. The file normally creates the history table, because the dump holds it without its rows. For `tern` with `advance` Migra creates the table when the file did not. A `checksum` column gets the checksum of the baseline file. A table with a `NOT NULL` column that `record` does not fill, such as `dirty`, needs the baseline's row from the file itself: append `INSERT INTO app.schema_migrations VALUES (100, false);`. Any other row is refused (`history-written-by-file`), and so is a table that is missing or lacks a mapped column (`history-table-missing`).

- `already-started`: this graph already has an adoption or an SQL file here.
- `schema-not-empty`: names an object in a registered schema. A dump does not go into a schema that is in use; [adopt the database](postgresql.md#adopt-an-existing-database) instead.

[The next file](#continue-with-the-next-file) is the first one after the baseline's version, as in an adopted database at that version. Older files may stay in `directory`: Migra counts them as applied and keeps no receipts for them. The same holds for an adopted database that the earlier tool started from a baseline of that version, so that every row of its history has a later one. The earlier tool can go on too if it looks only at the version, like `tern`. SQLx runs every file that has no row, so give it a directory without the older files and with the baseline itself, named for its version.

### What Migra cannot check

- Work outside the database is not rolled back or seen, such as `dblink` or a foreign server.
- `setval` and `nextval` are not undone by a rollback.
- A function in SQL that writes a table counts as a write even when the file only declares a cursor over it.
- A file is not refused for a subscription, a user mapping or a grant on another database that it makes inside a function or a `DO` block, or for a comment on anything but a table, view or sequence outside the registered schemas.
- If another session changes definitions or rebuilds a table or index outside the registered schemas, or makes a large object, while the file runs, Migra cannot tell that from the file's work and may refuse it. Create a new plan.
- With `advance`, the history holds only the last version. A file that turns up below it later, such as 008 after 009 was applied, counts as applied and never runs. tern itself refuses a directory in which a number is missing.
- A tool that takes no advisory lock can read the history before the file and record the same version after it. Do not run both at once, or name the lock in `lock`.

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
- Each source reports `entry_count` (entries) or `heads` (checkpoint). `provenance` is `operator_manifest` for a manifest and `live_ledger` for a mapped table or a SQLx or Wrangler ledger. Sources are listed in input order: the SQLx ledger, the Wrangler ledger, table maps, then manifests.
- A Wrangler source also reports `wrangler`: the `binding_ref`, `trust` (`observed_only`, or `matched` once a deploy manifest approved the applied run), and `last_applied`, the `id` and `name` of the last row of the fixed run, or `null` before any. In a plan that runs a pending file it adds `next` with the file's `name`, `sha256` and `mode`. After Migra applies a file, its row belongs to the fixed run, and later rows Wrangler adds are `external_advance`.
- A manifest source is `archived`. A mapped table is `current` while its definition and rows are unchanged, `external_advance` when the old tool only added rows, `ledger_drift` when a fixed row or the table definition changed or the table is gone, and `unknown` when it could not be read.
- After Migra applies an SQL file, both states compare with what the last file left, while `entry_count` and `heads` stay those of the adoption, or of the baseline in a database that [started from one](#start-a-new-installation-from-one-file). If the table has one row with the version, a higher version than the file's is `external_advance` and a lower one `ledger_drift`.

## Protection after adoption

A mapped table belongs to the tool that wrote it. A forward plan whose operation creates or changes that table stops with `plan.ledger-protected`. Migra never writes compatible records into it, except for a file it applies itself (see [Apply pending Wrangler files](#apply-pending-wrangler-files) and [Apply PostgreSQL SQL files](#apply-postgresql-sql-files)).
