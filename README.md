# Migra

Migra is a migration CLI for teams and agents that need to review an exact change, apply it to a selected target, and recover the original result after a retry. Each environment can name its own resources, database targets, and managed schemas. Worktree contexts can select different environments in the same project.

## Install a published release

The following commands become available after a stable release and its installer scripts are published. Platform availability follows the selected release.

```sh
curl -fsSL https://jinyongp.dev/migra/install.sh | sh
```

```powershell
irm https://jinyongp.dev/migra/install.ps1 | iex
```

The scripts install the approved version and select it on a fresh home directory. On Linux, add `$HOME/.local/bin` to your `PATH` if needed. For a fixed version, add its tag to the URL before the filename, for example `/migra/v1.2.3/install.sh`.

## Try the development build

The checkout builds the `0.0.0` development version. The native project and PostgreSQL paths currently run on Linux, including WSL. The first example needs no database or credentials.

From the repository checkout, build the pinned Rust workspace packages and make the resulting CLI available for the examples.

```sh
cargo build --locked -p migra-cli --features bundled-sqlite --bin migra
export PATH="${CARGO_TARGET_DIR:-$PWD/target}/debug:$PATH"
migra version
```

## Create a project and a draft

Use an empty project directory. `init` creates `migra.toml` and `migra.lock.json`. Keep project configuration in the versionless TOML file. The lock records exact tool and interpretation selections.

```sh
mkdir migration-demo
cd migration-demo
migra init --project-id migration-demo
migra document check --source-file migra.toml
migra change new --name 'Add order labels' --request-id create-labels-draft
```

`Document checked` confirms that the shipped TOML reader accepts the file. `Draft created` shows the ID of the new draft and its source path. Edit that TOML file, then use the draft ID from the output to read the updated revision.

To use a different project configuration filename, pass its path before the command, such as `migra --config ./checkout/preview.toml env list`. Migra uses that directory for the project and its lock. A missing or invalid explicit file stops the command.

```sh
migra change show "$draft_id" --output json
migra request show create-labels-draft --output json
```

For automation, capture `data.resource.id` from `change new --output json`. Preserve request IDs across retries of the same operation. `request show` reads the stored result and its disposition.

## Select environments and run fixed plans

Environment names are project choices. Create separate environments when their target selections or migration histories differ.

```sh
migra env create regional-preview
migra env create tenant-eu
migra env list
```

For a live PostgreSQL migration, use an explicitly registered PostgreSQL 17 or 18 database and schema scope, a verified release and profile in `migra.lock.json`, and an owner-managed TLS connection and authorization. First authority initialization requires an explicit baseline plan and owner grant. With a built candidate registered under `orders-labels`, the following commands review and apply a fixed plan in one selected scope.

```sh
migra inspect --target "$target_id" --scope "$scope_id" --graph "$graph_id"
migra plan create --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
  --to orders-labels --request-id plan-orders-labels
migra plan show "$plan_id"
migra apply --plan "$plan_id" --request-id apply-orders-labels
migra request show apply-orders-labels --output json
migra status --live --target "$target_id" --scope "$scope_id" --graph "$graph_id"
```

Set `plan_id` from the created plan. `apply` uses that fixed plan and reports the run ID and outcome. If delivery is ambiguous, use `request show` or `run reconcile` with the original run ID before deciding how to proceed. Use `migra --help` to see the command hierarchy.

`status --live` observes one explicit PostgreSQL selection and checks the retained frontier against its authority. Unattributed revisions can leave the frontier unknown. Run `status` without `--live` to read retained history offline.

For a PostgreSQL bootstrap from an eligible original atomic plan, create a squash with `squash create --mode bootstrap --from "$original_plan" --to "$original_plan"`. Check it with `squash check`, then use `squash publish` with the returned catalog revision to retain the original closure in the project. Pass the squash ID to `plan create --to "$squash_id"` with the destination target, scope and graph. The destination must be an isolated empty database at its first Migra authority revision. Apply the returned plan through the usual `apply` command.

## Verify a migration in a fixture

Use a dedicated PostgreSQL database initialized at its first Migra authority revision. The fixture's owner enrolls the database incarnation and exact suite for the current worktree. Revoke public connection access and remove connection grants to roles other than the owner. The built-in forward case runs a pinned candidate through the usual planning and apply commands and keeps the fixture for inspection.

```sh
migra test list --suite migration.migra-test.toml
migra test run --suite migration.migra-test.toml --fixture "$fixture_id" \
  --request-id verify-order-labels --output json
migra request show verify-order-labels --output json
```

The result includes the test assertion and the underlying migration run ID. Keep the request ID to recover the same result after a retry.

The [fixture enrollment provider](crates/migra-host/src/fixture_registration.rs) defines the owner-managed record and its location. The [signed fixture test](crates/migra-cli/src/apply_command/journey.rs) shows the complete enrollment and verification sequence against a disposable database.
