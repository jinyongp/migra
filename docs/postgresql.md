# PostgreSQL migrations

Use PostgreSQL 17 or 18. Run these commands from an initialized Migra project.

## Create and select environments

Name environments to match your project. Use separate environments when targets or migration histories differ. Worktree contexts can select different environments in the same project.

```sh
migra env create regional-preview
migra env create tenant-eu
migra env list
```

To select an environment for a worktree with no saved context, run `migra context set --env regional-preview`. See `migra env bind --help` to bind an environment to a registered target.

### Choose a project configuration

`migra.toml` holds versionless project settings. Run `migra document check --source-file migra.toml` after editing it.

To choose another TOML file, pass its path before the command.

```sh
migra --config ./checkout/preview.toml env list
```

Migra resolves the project and its lock relative to that file. A missing or invalid explicit file stops the command.

## Connect a PostgreSQL target

### Declare and register the target

1. Pin the CLI. Set `version` to the release that `migra version` shows, without the part after `+`, and `lock_revision` to `data.lock_revision` of `migra lock check --cli --output json`.

   ```sh
   migra lock update --cli "$version" --if-revision "$lock_revision"
   migra adapter list
   ```

   The list must contain `migra.postgres`. If it does not, that release has no PostgreSQL profile and cannot run PostgreSQL migrations; [update Migra](updating.md) and update the lock again.

2. Declare the connection and the schemas that Migra manages in `migra.toml`. The connection must use TLS with a verified server name, unless it [stays on this machine](#connect-without-tls-on-this-machine).

   ```toml
   [[connections]]
   id = "orders-db"
   adapter = "postgresql"
   endpoint = { kind = "tcp_database", host = "db.example.com", port = 5432, database = "orders", user = "migration", tls = { kind = "verify_full", trust_ref = "orders-ca" } }
   credential = { kind = "provider", provider = "local", reference = "orders-password" }

   [[scopes]]
   id = "orders"
   adapter = "postgresql"
   selector = { type = "postgresql.schemas", version = 1, names = ["public"] }
   ```

3. Register the target. `data.resource.id` of the JSON output is its target ID.

   ```sh
   migra target register Orders --adapter postgresql --connection-ref orders-db --scope-ref orders
   ```

### Authorize the connection

The database owner says what this Migra home may do with the target. This command connects with the password and the certificate authority, reads which database it is, and writes a [connection policy](connection-policies.md) for 90 days.

```sh
migra target authorize --target "$target_id" --scope orders --graph main \
  --secret-file ~/secrets/orders-password --ca-file ~/secrets/orders-ca.pem \
  --allow-initialize --allow-apply
```

`--allow-initialize` lets a baseline or adoption plan start the Migra history of a database that has none, and `--allow-apply` lets Migra apply plans. Without them, the policy only allows reading. Keep the password file outside the checkout. Migra copies the password into its home and shows it nowhere.

Run the command again to renew or change the policy. Each home that uses the database needs its own; see [Continue a database from another home](continuing.md#continue-a-database-from-another-home).

### If Migra cannot use the connection

The diagnostic names what to check:

| Name | Check |
| --- | --- |
| `connection.address` | The name in `host` can be looked up from this machine. |
| `connection.server` | The server answers at its address and port, and the certificate authority signed the certificate for `host`. |
| `connection.certificate-authority` | The file of the certificate authority holds a certificate. |
| `connection.sign-in` | The user, the password and the server's `pg_hba.conf`. |
| `connection.database` | The database exists and the user may connect to it. |
| `connection.server-version` | The server is PostgreSQL 17 or 18 and still has the major version that was authorized. |
| `target.identity-mismatch` | The connection reaches the database and the history that were authorized. |
| `baseline.authority-present` | Migra already manages this database. Continue with other plans, or authorize it again. |
| `baseline.history-regressed` | The database lost a history that this home has seen, for example through a restore. Authorize it again to start a new one. |
| `target.schema-missing` | Every registered schema exists. |

The names that start with `authorize.` are in [If the command stops](connection-policies.md#if-the-command-stops).

### Connect without TLS on this machine

An SSH tunnel, a cloud provider's database proxy, a development server or a service container in CI is reached at a loopback address and often has no TLS. Declare that in the connection, with a name of your choice as `policy_ref`:

```toml
endpoint = { kind = "tcp_database", host = "localhost", port = 5432, database = "orders", user = "migration", tls = { kind = "disabled", policy_ref = "orders-tunnel" } }
```

Authorize it without `--ca-file`. Migra refuses an address that is not on this machine, and a policy that does not agree with the declaration. It never changes between TLS and plaintext by itself.

The tunnel protects the data on the network. On the machine itself, another program that takes the port first can receive the password, so use TLS where you do not trust the machine's other users.

## Review and apply a fixed plan

Before running a live migration, prepare the following.

- A registered PostgreSQL target that is [authorized](#authorize-the-connection) with `--allow-apply`, a managed schema scope, and a migration graph.
- An existing Migra history in the database. Create it with an explicit baseline plan for an empty database, or by [adopting an existing database](#adopt-an-existing-database).
- A built change candidate with one `postgresql.schema.transactional` version 1 operation, or with a `create_table` and an `add_nullable_column` for the same new table in one atomic step. The supported payload kinds are `create_table` and `add_nullable_column`. `add_nullable_column` accepts an ordinary table without indexes, keys, constraints other than `NOT NULL`, triggers, column defaults, row security or partitions. [Payload schema](../crates/migra-adapter-postgres/schemas/payloads-v1.schema.json)

1. Set `target_id`, `scope_id`, and `graph_id` to the selected target, scope, and graph. Set `candidate_id` to the built candidate's ID. Inspect the target and create the plan. Use a distinct request ID for each new operation.

   ```sh
   migra inspect --target "$target_id" --scope "$scope_id" --graph "$graph_id"
   migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
     --to "$candidate_id" --request-id plan-orders-labels
   ```

2. Set `plan_id` to the returned plan ID. Review that plan before applying it.

   ```sh
   migra plan show "$plan_id"
   migra apply --plan "$plan_id" --request-id apply-orders-labels
   ```

3. Save the run ID returned by `apply`. If the response is lost, [recover the original result](automation.md#recover-an-original-result) before issuing another operation.

### Check migration status

Read retained history for an environment without connecting to PostgreSQL.

```sh
migra status --env regional-preview
```

Add `--live` with a target, scope, and graph to observe the database. The current migration state can remain unknown when Migra cannot attribute a revision.

```sh
migra status --live --target "$target_id" --scope "$scope_id" --graph "$graph_id"
```

## Adopt an existing database

Use adoption when the selected schemas already contain tables but have no Migra history. The target must be [authorized](#authorize-the-connection) with `--allow-initialize`.

1. Create the adoption plan. Planning reads the database and stores a fixed plan locally. It writes nothing to the database.

   ```sh
   migra plan create --adopt-existing --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
     --request-id adopt-orders
   ```

2. Set `plan_id` to the returned plan ID. `plan show` lists the physical target and the observed schema that becomes the baseline. Apply the plan with its own request ID.

   ```sh
   migra plan show "$plan_id"
   migra apply --plan "$plan_id" --request-id apply-adopt-orders
   ```

The apply step writes only Migra metadata and its receipt. It stops with a conflict (`adoption.schema-drift`) if the business schema changed after planning; create a new plan in that case. Repeating `apply` with the same request ID returns the original receipt. After adoption, `migra status --live` reports the evidence as `adoption_ref`, and later plans continue from the adopted baseline.

Adoption refuses an empty database. Initialize it with an explicit baseline plan instead. It also refuses a database that already has Migra history.

### What the baseline covers

The plan reads the definitions of the selected schemas from `pg_catalog`. It never reads business rows or sequence counters. The baseline records these objects by kind and name:

- tables with their columns, types, defaults, identity, generated columns, collations, partitioning, inheritance and row security settings
- constraints, indexes, views, materialized views, triggers, functions and procedures
- sequences and the columns that own them
- enum, domain, composite and range types
- row security policies and extensions installed in the selected schemas
- the owner of each schema, table, view, sequence, function and type, and the privileges granted on it or its columns
- default privileges (`ALTER DEFAULT PRIVILEGES`) for the selected schemas and for the whole database

Owners and privileges are compared like the other definitions, so a `GRANT` after planning is drift. A database adopted by an earlier version of Migra has no recorded privileges, and `migra status --live` compares the rest.

It also records which of these objects depend on objects in other user schemas. Column `NOT NULL` is part of the column on both PostgreSQL 17 and 18, so PostgreSQL 18 `NOT NULL` constraints do not change the baseline.

Planning refuses (`adoption.unsupported-object`) when a selected schema contains aggregates, operators, operator classes or families, collations, conversions, text search objects, rules, extended statistics, foreign tables or base types. The observation from `migra inspect` with the `relations_and_columns` layer lists them under `state.catalog.unsupported`. Move or drop them, or leave their schema out of the scope, then plan again.

Apply compares the baseline again inside the transaction that creates `_migra`, after it takes the Migra guard. A patch release of the same PostgreSQL major keeps the baseline valid. A different major version is drift.

### Stop schema changes while adopting

The Migra guard does not stop other tools. Keep the database stable from planning until apply returns:

1. Pause deployments, migration tools and jobs that run DDL against the selected schemas, and any tool that writes the migration history tables you plan to import.
2. Create the adoption plan and review it with `migra plan show`.
3. Apply the plan.
4. Resume the paused tools only after Migra owns the schema history, or keep them stopped if Migra replaces them.

If apply reports `adoption.schema-drift`, something changed in between. Find the change, decide whether it belongs in the baseline, and create a new plan.

The selected schemas can have about 50,000 columns together, and the definition of one table, view or function can take about 1 MiB. Planning fails for a larger scope; split it into smaller scopes.

To import another tool's migration history with the adoption, see [Import existing migration history](adoption.md). To run that tool's next SQL file afterwards, see [Apply PostgreSQL SQL files](adoption.md#apply-postgresql-sql-files).

### Read history tables outside the scope

A history table map may name a table outside the registered schemas, such as a tool's own `legacy.schema_migrations`. Migra reads such a table only when the operator allows its columns in [`external-history-policy.json`](connection-policies.md#external-history-policyjson), a file beside the connection policy. Without it, planning stops with `migra.authority.denied`.

The adoption plan fixes the digest of the file. Apply reads the file again and stops with `adoption.history-policy` if it changed or was removed. Row security on an allowed table must let the connection role read every row.

## Bootstrap an empty database from a squash

Use the source database's first migration after Migra authority initialization. The bootstrap rewrite supports an atomic create-table and add-column pair on the same table. The candidate must have no base candidate or declared external effects. Use a separate, empty destination database at its first Migra authority revision.

1. Set `original_plan` to the original plan ID and prepare the bootstrap package.

   ```sh
   migra squash create --mode bootstrap --from "$original_plan" --to "$original_plan"
   ```

2. Set `squash_id` and `catalog_revision` from the result. Check and publish the package, then confirm that `squash check` reports the bootstrap rewrite among the checked layers.

   ```sh
   migra squash check "$squash_id"
   migra squash publish "$squash_id" --if-revision "$catalog_revision"
   migra squash check "$squash_id"
   ```

3. Create a new destination plan with `migra plan create --to "$squash_id"` and the destination target, scope, and graph. Review and apply the returned plan ID.
