# Continue a project in another place

A project and the databases it manages are not tied to one folder or one computer. You can go on from another clone or worktree, a CI container, a new computer, or a backup of the Migra home (`~/.migra`).

Every change records in the database what another Migra home needs to continue it. A home without that history reads it from the database the first time it looks there.

## Connect another folder

Run `migra init` in the folder that has the project's `migra.toml` and `migra.lock.json`.

```sh
git clone "$repository" orders
cd orders
migra init
```

If the home already knows the project, the folder joins it and shares its targets, drafts, plans and runs. Otherwise the home registers the project with its original ID. `init` changes neither file. A command in a folder that is not connected stops with `local.folder-project`.

The folders of a project stay independent of each other. You can move or delete any of them, including the one that created the project. `migra worktree list` shows the connected folders. For a project that Migra 0.5.0 or older created, only that first folder may show itself.

## Continue a database from another home

Another home needs its own access to the database. Nothing that grants access is in the repository or in the database.

1. Connect the folder with `migra init`.
2. Register the target again with the project's connection and scope.

   ```sh
   migra target register Orders --adapter postgresql --connection-ref orders-db --scope-ref orders
   ```

3. Authorize that target, as for [PostgreSQL](postgresql.md#authorize-the-connection) or [SQLite and D1](sqlite-d1.md#host-authorization). The database has its Migra history, so `--allow-initialize` is not needed.

   ```sh
   migra target authorize --target "$target_id" --scope "$scope_id" --graph "$graph_id" \
     --secret-file ~/secrets/orders-password --ca-file ~/secrets/orders-ca.pem --allow-apply
   ```

4. Read the state of the database.

   ```sh
   migra status --live --target "$target_id" --scope "$scope_id" --graph "$graph_id"
   ```

The home now has the committed runs of the other homes, with their plans and receipts. `run list`, `run show`, `plan show` and `plan export` show them, a new plan starts from the current state, and a change can be undone from a home that did not make it. Later commands that read the database for `status --live` or a plan add only what is new.

If you use the home again, for example with a cache in CI, steps 1 to 3 are done once.

### What the database keeps

| In the database | Only in the home that made it |
| --- | --- |
| Each committed run with its plan and receipt | Plans that were not applied, and runs that failed |
| The documents that these name, such as the SQL that ran, the change candidate and the observed schema | Drafts, contexts and environments |
| | Connection policies, passwords, tokens and Migra's own program |

Documents are compressed and each is stored once. On PostgreSQL they are rows of Migra's own `_migra.records`; SQLite and D1 have the table `_migra_evidence`. They are written together with the change, so a change that cannot record them does not happen.

A run whose change uses a protected value stays in the home that made it, and other homes stop with `history.runs-missing`.

### Work from several homes

Plan and apply in the same home. Two homes can plan at the same state, but only the first apply succeeds. The other stops without changing the database; create a new plan there.

If a home stops after its change committed, the others already see the change. In the home that stopped, find the run with its request ID and [reconcile it](automation.md#recover-an-original-result).

Homes that change different databases of a project can use the same request IDs.

## Databases that an older Migra manages

Migra 0.5.0 and older recorded less in the database. After an [update](updating.md), the next `apply` from the home that made the earlier changes adds what is missing. A long history can need more than one `apply`. Until then, other homes stop with `history.runs-missing`.

If several homes made earlier changes, run one apply from each of them.

## Change the lock in the repository

`migra.lock.json` belongs to the repository. When one folder moves it to a new version, the others take the changed file as it is after you pull it. Migra checks that it is a lock of this project whose pins it can verify. A lock from a newer Migra stops with `lock.newer-version`; [update Migra](updating.md).

## Restore a home

A home can be restored from a backup or moved to another path. It keeps its identity, and what other homes changed in the meantime is read from the database. The backup must contain all of `~/.migra`. A database file is never part of it.

A [connection policy](connection-policies.md) of a SQLite file names the file itself, so authorize the target again when the database file was copied to another place.

## Copies of a SQLite file

A copy of a managed file has the same history as the original, and a change of one of them would count for both. A home that uses one of the files therefore stops with `history.database-copy` for the other one. To try a change on a copy first, use it from a home of its own. If the copy replaces the original, delete the original file or remove its target.

## If Migra stops

| Name | Meaning |
| --- | --- |
| `local.folder-project` | The folder is not connected to a project. Run `migra init` in it. |
| `project.config-identity` | `migra.toml` names another project than the home has for this folder. |
| `history.runs-missing` | The database has runs without a record of them. Apply once from the home that made them. |
| `history.not-recorded` | The database refused the record of the run, for example because its disk is full. Nothing was changed. |
| `history.database-copy` | This home uses another copy of the same SQLite file. See [Copies of a SQLite file](#copies-of-a-sqlite-file). |
| `history.newer-version` | A newer Migra recorded the history. [Update Migra](updating.md). |
| `history.run-id` | Two databases of the project have a run with the same ID, because Migra 0.5.0 or older applied a change to each with the same request ID. Use a separate home for each of these databases. |
| `history.evidence` | A record in the database is damaged, was changed, or belongs to another database. Restore the database's `_migra` tables from a backup. |
| `lock.file-missing`, `lock.file-invalid`, `lock.file-project` | `migra.lock.json` is not in the folder, is not a lock, or belongs to another project. Restore it from the repository. |
| `lock.file-documents`, `lock.file-registration` | The lock names a release or an adapter that this home cannot verify. |
