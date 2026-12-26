# SQLite and Cloudflare D1 targets

Use Migra's built-in SQLite and D1 profiles to initialize an empty database, plan schema changes, and recover the result of an interrupted apply. Each plan applies one change to one database and one migration graph.

## Register a target

Start from an initialized project with a migration graph. If the matching SQLite or D1 profile is already in the worktree lock, continue with connection setup. For first-time profile enrollment, the CLI pin command below adds the profiles to the worktree lock.

Run `migra lock check --cli --output json` and use `data.lock_revision` for `lock_revision`. If the project has no CLI pin yet, the check exits with status 5 and still returns the revision.

```sh
migra lock update --cli "$version" --if-revision "$lock_revision"
migra adapter list
```

Add the connection and whole-database scope to `migra.toml`. This example declares local SQLite.

```toml
[[connections]]
id = "orders"
adapter = "migra.sqlite"
endpoint = { kind = "local_database", path = "orders.sqlite", profile_ref = "sqlite-local-v1" }
credential = { kind = "none" }

[[scopes]]
id = "orders-db"
adapter = "migra.sqlite"
selector = { type = "sqlite.database", version = 1, payload = { file = "orders-db.json", bindings = {} } }
```

For D1, use `migra.d1` in both declarations and replace the endpoint and credential.

```toml
endpoint = { kind = "registered", profile_ref = "d1-rest-v1", payload = { file = "d1.json", bindings = {} } }
credential = { kind = "provider", provider = "local", reference = "orders-d1" }
```

Use the matching adapter ID when registering the target. Save the returned target ID.

```sh
migra target register Orders --adapter migra.sqlite --connection-ref orders --scope-ref orders-db
```

### Host authorization

The database owner says what this Migra home may do with the target. The command opens the database, reads which one it is, and writes a [connection policy](connection-policies.md) for 90 days.

```sh
# SQLite: the path in the endpoint starts at this directory
migra target authorize --target "$target_id" --scope orders-db --graph "$graph_id" \
  --root /srv/orders --allow-initialize --allow-apply

# D1
migra target authorize --target "$target_id" --scope orders-db --graph "$graph_id" \
  --secret-file ~/secrets/d1-token --account-id "$account_id" --database-id "$database_id" \
  --allow-initialize --allow-apply
```

`--allow-initialize` lets a baseline or adoption plan start the Migra history of a database that has none, and `--allow-apply` lets Migra apply plans. Without them, the policy only allows reading. Run the command again to renew or change the policy, and then create plans that are not applied yet again. Each home that uses the database needs its own policy; see [Continue a database from another home](continuing.md#continue-a-database-from-another-home).

- A SQLite file must exist, and only its owner may open it. Use `DELETE` or `WAL` journal mode and give SQLite access to its journal files in the database directory. Read-only WAL connections can also create `-wal` and `-shm` files there. [SQLite WAL permissions](https://sqlite.org/wal.html#read_only_databases)
- Scope the D1 token to the account, with D1 Read for reading and [reconciling](automation.md#recover-an-original-result), or D1 Write for initialization and apply. Keep the token file outside the checkout. Migra copies the token into its home and shows it nowhere. Before each request to D1, it checks that the policy and the token are still the ones that the command started with. [Cloudflare API token permissions](https://developers.cloudflare.com/api/resources/d1/subresources/database/methods/query/)

### If Migra cannot use the database

The diagnostic names what to check:

| Name | Check |
| --- | --- |
| `connection.database` | For SQLite, the file exists under the directory of `--root` and only its owner can open it. For D1, Cloudflare is reachable and has a database with these IDs. |
| `connection.sign-in` | Cloudflare accepts the token for this account and database. |
| `connection.database-busy` | No other program holds a lock on the SQLite file. |
| `target.identity-mismatch` | The file at that path is the one that was authorized. A replaced file has another identity; authorize it again. |
| `target.registration-changed` | The registration, the lock and the policy are those that the plan was made with. Authorize the target again if they changed, and create the plan again. |

The names that start with `authorize.` are in [If the command stops](connection-policies.md#if-the-command-stops).

## Initialize and apply

1. Inspect the selected target with `migra inspect --target "$target_id" --scope orders-db --graph "$graph_id" --output json`. For an empty database, use `data.observation_ref` as `state` and `data.selection.selection.resolved_extent` as `management_scope` in a `plan create --input` request. Set the scalar selection to the same target, scope, and graph and use the `baseline` intent with `initialize_authority: true`. Review and apply that plan to create Migra's history.
2. Author a `sqlite.schema.transactional` version 1 operation with required transaction and effect receipt. The supported payload kinds are `create_table`, `add_nullable_column`, and `create_index`. Table creation accepts `columns` with `name` and `type`, and an optional single-column `primary_key`. Use `integer`, `real`, `text`, or `blob`. Added columns are nullable and indexes are nonunique. [Payload schema](../crates/migra-contracts/schemas/sqlite-transactional-v1.schema.json)
3. Build the candidate and select it with `migra plan create --target "$target_id" --scope orders-db --graph "$graph_id" --to "$candidate_id"`. Review with `migra plan show "$plan_id"` and apply with an explicit request ID.

```sh
migra apply --plan "$plan_id" --request-id apply-orders
migra status --live --target "$target_id" --scope orders-db --graph "$graph_id"
```

The first profiles cover new Migra-managed databases. Proceed with baseline initialization when the target contains no user schema objects. Migra stops planning and applying new changes if the same database generation loses history or falls behind a commit already recorded by the project.

## Adopt an existing SQLite file

To bring an existing local file with tables under Migra, select the `sqlite-local-v2` profile in the connection (`profile_ref = "sqlite-local-v2"`). It behaves like `sqlite-local-v1` and also declares adoption. Authorize the target with `--allow-initialize --allow-apply`.

```sh
migra plan create --adopt-existing --target "$target_id" --scope orders-db --graph "$graph_id" \
  --request-id adopt-orders
migra plan show "$plan_id"
migra apply --plan "$plan_id" --request-id apply-adopt-orders
```

Planning only reads the file. The baseline records each `sqlite_schema` row except `rootpage`, together with the columns, indexes (including the ones SQLite creates for `UNIQUE` and `PRIMARY KEY`) and foreign keys of each table. It never reads business rows. Objects whose names start with `sqlite_` or `_migra_` are outside the baseline. Planning refuses an empty file (`adoption.empty-target`), a file with Migra history, a virtual table (`adoption.unsupported-object`) and a file with more than 10,000 schema objects. Migra keeps the recorded schema in the local store as a short document and ordered pages, each well within the 1 MiB artifact limit, and refuses a page that is missing, reordered or belongs to another schema. Recording it reads nothing more from the database.

Apply writes only Migra's tables and the receipt, in the same `BEGIN IMMEDIATE` transaction that compares every schema definition byte for byte with the baseline. Any change after planning, including a change in letter case, stops with `adoption.schema-drift` and leaves the file as it was; create a new plan. Keep other tools from changing the schema until apply returns. Recover a lost reply as described below.

To import another tool's migration history table, such as `d1_migrations`, with the adoption, see [Import existing migration history](adoption.md). A mapped table and its indexes and triggers leave the baseline and are fixed with their rows instead.

## Adopt an existing D1 database

Use the `d1-rest-v2` profile the same way: set `profile_ref = "d1-rest-v2"` in the connection endpoint and authorize the target with `--allow-initialize --allow-apply`. The token needs D1 Read to plan and D1 Write to apply.

Planning reads the schema in two REST batches. D1 does not allow pragma table functions over catalog columns, so the second batch binds the table names from the first as JSON and reads the schema table again. A change between the two batches stops planning with `adoption.schema-drift`. D1's own `_cf_KV` table is outside the baseline, like `sqlite_` and `_migra_` objects.

Apply sends one REST batch that compares the schema with the baseline, creates Migra's tables and records the receipt. D1 runs the batch as one transaction, so a change after planning rolls everything back and stops with `adoption.schema-drift`. The comparison binds the baseline as JSON values of at most 512 KiB, split between objects. Migra refuses the plan with `adoption.schema-guard-limit` before sending anything when one object definition does not fit in a value, or when the comparison exceeds 100 parameters or a 2 MiB request. Apply stops with the same name if the comparison and [what the run records](continuing.md#what-the-database-keeps) exceed that request together. [D1 limits](https://developers.cloudflare.com/d1/platform/limits/)

If the batch ends without a definite result, for example because it exceeded D1's 30-second limit or the reply was lost, the run stays unknown. Recover it as described below; Migra reads the receipt of the original request ID.

## Run Wrangler migrations from an existing deployer

A deployer that already runs `wrangler d1 migrations apply` can hand each file to Migra instead, after the database is adopted with its Wrangler binding ([Read a Wrangler D1 ledger](adoption.md#read-a-wrangler-d1-ledger)). A new, empty database is adopted the same way and gets every file from Migra. Migra runs the file and records it in `d1_migrations` with Wrangler's own id and `applied_at` rules, in one D1 batch. A deployer that does not approve files one by one can run [all pending files as one plan](adoption.md#apply-pending-wrangler-files) with `--wrangler-through`. Workers that read `max(id)` of `d1_migrations` keep working unchanged.

Inside the lock the deployer already holds for a deployment:

1. Read the approved file name, its SHA-256 and the mode (`online` or `maintenance`) from the deployment record, such as `deployment.json`.
2. Before the first file, write the deploy manifest of the applied run from the bytes at the original deployment commit, not the working tree (`git show "$commit:migrations/0001_init.sql" | sha256sum`). Later files need no manifest, and neither does a database that [started empty](adoption.md#start-an-empty-database).
3. Create the plan and compare its `next` with the deployment record:

   ```sh
   migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
     --wrangler-next 0002_orders.sql \
     --wrangler-expected-sha256 "$sha256" --wrangler-mode maintenance \
     [--wrangler-applied-manifest deploy.json] \
     --request-id "plan-$checkpoint" --output json
   migra plan show "$plan_id" --output json
   ```

   The Wrangler source in `external_history.sources[]` has `wrangler.next` with `name`, `sha256` and `mode`, and `wrangler.last_applied` with the `id` and `name` of the row before it.
4. When `next` equals the deployment record, apply with the checkpoint's stable request ID, so a retry returns the same result:

   ```sh
   migra apply --plan "$plan_id" --request-id "apply-$checkpoint" --output json
   ```

5. Record the request ID and the run ID in the checkpoint before releasing the lock.

Planning refuses a history that no longer matches:

| Diagnostic `rule` or label | Cause |
| --- | --- |
| `file-missing`, `file-order` | A file of the applied run is gone, or the files are in another order. |
| `file-changed` | An applied file's bytes differ from the fixed run. |
| `file-not-next`, `file-not-pending` | `--wrangler-next` is not the first pending file, or no file is pending. |
| `file-applied` | The file of `--wrangler-through` is already applied. |
| `file-range-limit` | The files up to `--wrangler-through` are more than 128 or do not fit in one D1 batch. |
| `sha256-mismatch` | The file's bytes differ from `--wrangler-expected-sha256`. |
| `wrangler.ledger-drift` | A row of `d1_migrations` was removed, renamed or added since the fixed run. |
| `wrangler.approval-required` | The binding is `observed_only` and no deploy manifest was given. |
| `adoption.schema-drift` | The business schema differs from the one the fixed run left. |

If apply ends without a definite result, keep the request ID and run ID in the checkpoint and continue with `migra run reconcile "$run_id"`, which needs the write grant for a Wrangler file. It returns the original receipt, or records no effect when the batch did not commit. Do not run Wrangler or plan the next file until the run is settled; planning refuses while a run is unresolved.

### Hand the database back to Wrangler

Once the last run is committed and its receipt read, the deployer can go back to `wrangler d1 migrations apply`. Do it under the same lock, so that no Migra plan is applied at the same time. Wrangler continues from `max(id)` and the files Migra recorded.

After the handback, `migra status --live` reports the Wrangler source as `external_advance` while Wrangler has only added rows after the ones Migra fixed. It also reports `schema_state: drift` when those files changed the business schema. A Migra plan made before the handback no longer applies: its batch compares the ledger rows and the schema and rolls back with no effect. To run files with Migra again, adopt the database again.

### Child rows and table rebuilds

SQLite cannot change most column definitions in place, so migrations rebuild a table: create a new table, copy the rows, drop the old one and rename the new one. D1 enforces foreign keys, and `DROP TABLE` deletes the parent's rows first. Each child declared `ON DELETE CASCADE` loses the rows that refer to them; `ON DELETE SET NULL` or `SET DEFAULT` children lose their references. `PRAGMA defer_foreign_keys` does not stop these actions.

Planning lists each such parent and child in `external_file.cascades`. For every child that is not allowed, the batch checks that the file leaves the number of its rows unchanged (for `SET NULL` and `SET DEFAULT`, only rows whose key is not null or not its default). It does not read the child tables: before the file it creates `_migra_cascade_watch` triggers that add or subtract one for each child row the file deletes, inserts or moves between those states, and it drops them after the check. The extra cost is one small write per changed child row. A different count rolls back the file, the ledger row and the Migra version, and the run ends with no effect. `plan show` names the pair; the file must keep the rows itself.

- Back up and restore: copy the child rows to a temporary table before the rebuild, and insert or update them back before `PRAGMA defer_foreign_keys = OFF`.
- Guard an empty parent: when the parent is meant to be empty, a child has no row that refers to it, so the counts do not change. Make the file fail when the parent has rows rather than relying on it.
- `--wrangler-allow-cascade <child>`: use it only when losing those child rows or references is the intended result of the file, for example a child table the file empties anyway. The allowed children are kept in the plan and the receipt. A name that is no child of the file is refused with `cascade-unknown`.

## Recover an interrupted apply

Run `migra request show apply-orders` to find the original run ID if the apply response was lost. Then run `migra run reconcile "$run_id"`. Migra uses the current read grant for the originally bound database and returns the same receipt once it confirms the transaction. If the run is still unknown, preserve the request ID and run ID for the next reconciliation. When a program was killed while it wrote to a SQLite file, the next command that reads the file first lets SQLite undo the unfinished transaction. [Automation and retries](automation.md#recover-an-original-result)
