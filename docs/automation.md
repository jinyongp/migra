# Automate Migra

## Read structured results

In an initialized project, use `--output json` to read structured command data and `--no-input` for unattended runs.

```sh
migra change new --name 'Add order labels' --request-id create-labels-draft \
  --no-input --output json
```

Read the draft ID from `data.resource.id`. After editing the draft TOML, use that ID with `migra change show "$draft_id" --output json` to read the updated revision.

## Recover an original result

Keep the same request ID across retries of the same operation. Retrieve the retained result with the original request ID.

```sh
migra request show "$request_id" --output json
```

If you already have the original run ID and its effect is uncertain, use `migra run reconcile "$run_id"` to observe the existing run before deciding what to do next.

## Verify a migration in an isolated fixture

Prepare the fixture before running a suite.

- Use a dedicated PostgreSQL database at its first Migra authority revision.
- Revoke public connection access and remove connection grants to roles other than the owner.
- Enroll that database incarnation and the exact suite for the current worktree. See the [owner-managed enrollment record](../crates/migra-host/src/fixture_registration.rs) and the [signed fixture example](../crates/migra-cli/src/apply_command/journey.rs).

List the suite cases, then run the suite with its enrolled fixture ID.

```sh
migra test list --suite migration.migra-test.toml
migra test run --suite migration.migra-test.toml --fixture "$fixture_id" \
  --request-id verify-order-labels --no-input --output json
```

The built-in forward case plans and applies the pinned candidate and keeps the fixture for inspection. The result includes the test assertions and underlying migration run ID. Retrieve it again with `migra request show verify-order-labels --output json`.
