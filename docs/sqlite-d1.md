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

The owner configures `atomic-policy.json` in the project's registered host state under `connection-policies/<key>/`. The directory key is the hexadecimal digest of canonical JSON with `project`, `target`, and `scope` under the domain `migra/connection-policy-path/1/jcs-rfc8785-v1`. Keep the policy directory owner-only. The policy records the exact locked `profile`, retained `target_binding` and `target_revision`, `graph_id`, intended `incarnation`, `valid_until`, and the `write` and `initialize` grants. Set `format_revision` to `1`.

- For SQLite, set `endpoint.kind` to `sqlite`. Set `root` to the approved absolute local directory and `file` to the native identity of the existing owner-only database file. The registered relative path resolves under that directory. Use `DELETE` or `WAL` journal mode and give SQLite access to its journal files in the database directory. Read-only WAL connections can also create `-wal` and `-shm` files there. [SQLite WAL permissions](https://sqlite.org/wal.html#read_only_databases)
- For D1, set `endpoint.kind` to `d1` and include the `database` object with the Cloudflare `account_id` and `database_id`. Bind `provider` and `reference` to the matching connection credential. In the same private policy directory, store the account and database IDs in `d1.json` and the bearer token in the owner-only `d1.token`. Scope the token to the account with D1 Read for inspection and reconciliation, or D1 Write for initialization and apply. Migra authorizes token access separately for the fixed target, profile, and operation. Before each REST batch, it checks that the credential lease and token file still match. A new invocation can read a replacement token. Keep credential files outside the checkout. [Cloudflare API token permissions](https://developers.cloudflare.com/api/resources/d1/subresources/database/methods/query/)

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

To bring an existing local file with tables under Migra, select the `sqlite-local-v2` profile in the connection (`profile_ref = "sqlite-local-v2"`) and in its `atomic-policy.json`. It behaves like `sqlite-local-v1` and also declares adoption. The policy needs `initialize: true`.

```sh
migra plan create --adopt-existing --target "$target_id" --scope orders-db --graph "$graph_id" \
  --request-id adopt-orders
migra plan show "$plan_id"
migra apply --plan "$plan_id" --request-id apply-adopt-orders
```

Planning only reads the file. The baseline records each `sqlite_schema` row except `rootpage`, together with the columns, indexes (including the ones SQLite creates for `UNIQUE` and `PRIMARY KEY`) and foreign keys of each table. It never reads business rows. Objects whose names start with `sqlite_` or `_migra_` are outside the baseline. Planning refuses an empty file (`adoption.empty-target`), a file with Migra history, a virtual table (`adoption.unsupported-object`) and a file with more than 10,000 schema objects.

Apply writes only Migra's tables and the receipt, in the same `BEGIN IMMEDIATE` transaction that compares every schema definition byte for byte with the baseline. Any change after planning, including a change in letter case, stops with `adoption.schema-drift` and leaves the file as it was; create a new plan. Keep other tools from changing the schema until apply returns. Recover a lost reply as described below.

To import another tool's migration history table, such as `d1_migrations`, with the adoption, see [Import existing migration history](adoption.md). A mapped table and its indexes and triggers leave the baseline and are fixed with their rows instead.

## Adopt an existing D1 database

Use the `d1-rest-v2` profile the same way: set `profile_ref = "d1-rest-v2"` in the connection endpoint and select the matching locked profile in `atomic-policy.json`, with `initialize: true`. The token needs D1 Read to plan and D1 Write to apply.

Planning reads the schema in two REST batches. D1 does not allow pragma table functions over catalog columns, so the second batch binds the table names from the first as JSON and reads the schema table again. A change between the two batches stops planning with `adoption.schema-drift`. D1's own `_cf_KV` table is outside the baseline, like `sqlite_` and `_migra_` objects.

Apply sends one REST batch that compares the schema with the baseline, creates Migra's tables and records the receipt. D1 runs the batch as one transaction, so a change after planning rolls everything back and stops with `adoption.schema-drift`. The comparison binds the baseline as JSON values of at most 512 KiB, split between objects. Migra refuses the plan with `adoption.schema-guard-limit` before sending anything when one object definition does not fit in a value, or when the comparison exceeds 100 parameters or a 2 MiB request. [D1 limits](https://developers.cloudflare.com/d1/platform/limits/)

If the batch ends without a definite result, for example because it exceeded D1's 30-second limit or the reply was lost, the run stays unknown. Recover it as described below; Migra reads the receipt of the original request ID.

## Recover an interrupted apply

Run `migra request show apply-orders` to find the original run ID if the apply response was lost. Then run `migra run reconcile "$run_id"`. Migra uses the current read grant for the originally bound database and returns the same receipt once it confirms the transaction. If the run is still unknown, preserve the request ID and run ID for the next reconciliation. [Automation and retries](automation.md#recover-an-original-result)
