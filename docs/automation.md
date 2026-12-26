# Automate Migra

## Read structured results

In an initialized project, use `--output json` to read structured command data and `--no-input` for unattended runs.

```sh
migra change new --name 'Add order labels' --request-id create-labels-draft \
  --no-input --output json
```

Set `draft_id` from `data.resource.id`. Use `migra change show "$draft_id" --output json` to find the draft TOML in `data.source.source_file`. Run the same command after editing to get the updated `data.revision`.

When a command stops, read `diagnostics[]`. `code` names the kind of problem, and `message` and `parameters` name the exact reason, for example `adoption.schema-drift` in `parameters.reason.value` of a conflict. The reasons are fixed names that Migra defines. Migra never passes on the error text of a database, a library or another program; an SQL file that the server refuses is reported with the server's five-character SQLSTATE.

If Migra itself fails unexpectedly, it exits with status 1, writes one line to standard error and prints no result. Check the current state, for example with `migra request show`, before you run the command again.

## Recover an original result

Keep the same request ID across retries of the same operation. If a command was killed or its output was lost, run it again with the same ID. Migra finishes what the first attempt left, or returns the original result. An `apply` that had already started its change is never started twice: the repeated command exits with status 6, and `migra run reconcile` looks for the result in the database. An `apply` that stopped before that can also go on with `migra run resume "$run_id"`, or end with `migra run cancel "$run_id"`. A run that waits for a runner stops `run resume` with `run.queued-for-runner`, because the runner takes it.

A request ID belongs to one project in one Migra home, so projects that share a host can use the same IDs. A pipeline that starts with a new home reads the history from the database. [Continue a project in another place](continuing.md)

Retrieve the retained result with the original request ID.

```sh
migra request show "$request_id" --output json
```

A request ID keeps its original input, so `migra init` with the same ID and another project ID is refused. If `init` stopped because the project ID was already taken, give the request up and start again under a new ID. The refusal has the revision of the old request in `diagnostics[].facts.request.observed_revision`:

```sh
migra init --project-id orders-eu --request-id init-orders-2 \
  --replace-request-id init-orders --if-revision "$observed_revision"
```

Only a request that has not written the project files can be replaced.

If you already have the original run ID and its effect is uncertain, use `migra run reconcile "$run_id"` to observe the existing run before deciding what to do next. On PostgreSQL, a run that did not commit is recorded as failed without effect once another Migra change has committed, because it can no longer commit after that. Until then it stays unknown.

## Verify a migration in an isolated fixture

Use `test list` to inspect the suite before opening a database fixture.

```sh
migra test list --suite migration.migra-test.toml
```

`test run` supports one built-in forward case with a fixed candidate and an empty PostgreSQL fixture. Before running it, verify these prerequisites.

- The isolated database is at its first Migra authority revision, with `CONNECT` granted only to its owner.
- `fixture_id` is the ID your fixture owner enrolled for this database, suite, and worktree.

```sh
migra test run --suite migration.migra-test.toml --fixture "$fixture_id" \
  --request-id verify-order-labels --no-input --output json
```

The run keeps the fixture for inspection. Its result includes the assertion outcome and any migration run IDs. Retrieve the retained request with `migra request show verify-order-labels --output json`.
