# PostgreSQL migrations

## Select an environment

Name environments to match your project. Use separate environments when targets or migration histories differ. Worktree contexts can select different environments in the same project.

```sh
migra env create regional-preview
migra env create tenant-eu
migra env list
```

### Choose a project configuration

`migra.toml` holds versionless project settings. Run `migra document check --source-file migra.toml` after editing it.

To choose another TOML file, pass its path before the command.

```sh
migra --config ./checkout/preview.toml env list
```

Migra resolves the project and its lock relative to that file. A missing or invalid explicit file stops the command.

## Review and apply a fixed plan

Before running a live migration, prepare the following.

- A registered PostgreSQL target and managed schema scope. Check the server major in the [adapter's version check](../crates/migra-adapter-postgres/src/driver.rs).
- An owner-managed TLS connection and authorization. First authority initialization requires an explicit baseline plan and owner grant.
- A verified release and profile in `migra.lock.json`, plus a built change candidate.

1. Set `target_id`, `scope_id`, and `graph_id` to the selected target, scope, and graph. Set `candidate_id` to the built candidate's ID. Inspect the target and create the plan.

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

- Run `migra status` to read retained history offline.
- Observe a selected PostgreSQL scope with `--live`.

  ```sh
  migra status --live --target "$target_id" --scope "$scope_id" --graph "$graph_id"
  ```

  Revisions that Migra cannot attribute can leave the live frontier unknown.

## Bootstrap an empty database from a squash

Use an eligible original atomic plan and an isolated, empty destination database at its first Migra authority revision.

1. Set `original_plan` to the original plan ID and prepare the bootstrap package.

   ```sh
   migra squash create --mode bootstrap --from "$original_plan" --to "$original_plan"
   ```

2. Set `squash_id` and `catalog_revision` from the result. Check and publish the package to retain its original migration lineage.

   ```sh
   migra squash check "$squash_id"
   migra squash publish "$squash_id" --if-revision "$catalog_revision"
   ```

3. Create a new destination plan with `migra plan create --to "$squash_id"` and the destination target, scope, and graph. Review and apply the returned plan ID.
