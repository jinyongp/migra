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

## Review and apply a fixed plan

Before running a live migration, prepare the following.

- A registered PostgreSQL target, managed schema scope, and migration graph.
- An owner-managed TLS connection and authorization. First authority initialization requires an explicit baseline plan and owner grant.
- A verified release and profile in `migra.lock.json`, plus a built change candidate.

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

Use adoption when the selected schemas already contain tables but have no Migra history. The registered connection policy needs the same owner grant that first authority initialization uses.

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

The apply step writes only Migra metadata and its receipt. It stops with a conflict if the tables or columns changed after planning; create a new plan in that case. Repeating `apply` with the same request ID returns the original receipt. After adoption, `migra status --live` reports the evidence as `adoption_ref`, and later plans continue from the adopted baseline.

Adoption refuses an empty database. Initialize it with an explicit baseline plan instead. It also refuses a database that already has Migra history.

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
