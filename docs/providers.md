# Database providers and adoption profiles

This guide is for people adding a database provider or an external history reader to Migra. It covers where a provider is registered, which adoption capabilities it declares, and what an adoption write must guarantee.

## Execution profiles

An execution profile is an `(adapter_id, profile_id)` pair. `migra lock update` pins each enrolled profile in `migra.lock.json` together with its frozen adapter descriptor and runtime artifact. Plans and runs record the profile they used, and an interrupted run recovers under that original profile even after the lock moves on.

Because the descriptor is frozen, never change the capabilities or operations of a released profile. Add a new profile ID for new behavior, for example `d1-rest-v2` next to `d1-rest-v1`.

| Profile | Adapter | Connection `adapter` | Adoption capabilities |
| --- | --- | --- | --- |
| `sqlite-local-v1` | `migra.sqlite` | `sqlite`, `migra.sqlite` | none |
| `d1-rest-v1` | `migra.d1` | `d1`, `migra.d1` | none |
| `sqlite-local-v2` | `migra.sqlite` | `sqlite`, `migra.sqlite` | `adoption.observe`, `adoption.write` |
| `d1-rest-v2` | `migra.d1` | `d1`, `migra.d1` | `adoption.observe`, `adoption.write`, `adoption.external_file` for `wrangler.d1` |
| `postgres-tcp-v1` | `migra.postgres` | `postgresql`, `migra.postgres` | none |

PostgreSQL connections take their profile from the registered [connection policy](postgresql.md#authorize-the-connection). PostgreSQL profiles declare no adoption capabilities: the native PostgreSQL provider supports `plan create --adopt-existing` for every registered profile. Running [SQL files](adoption.md#apply-postgresql-sql-files) of an earlier tool is not a capability either: it needs the operation `postgresql.migration.files`, which `postgres-tcp-v1` declares, and the owner's permission (`migra target authorize --allow-sql-files`).

## Registering a built-in profile

A built-in profile needs three registrations:

1. An entry in `BUILTIN` in `crates/migra-cli/src/execution_profile.rs`. It names the adapter, profile, accepted `connections.adapter` values, native provider and declared capabilities. A PostgreSQL profile goes into `enrollments` in the same file instead, because no connection names it.
2. The profile in the release reader profile list (`scripts/release-assets.py`), so that the release names its runtime artifact.
3. `migra lock update --cli <version> --if-revision <revision>`, which enrolls every built-in profile that the selected release also lists.

A connection selects its profile through `endpoint.profile_ref`, which `local_database` and `registered` endpoints require. For `tcp_database`, the registered connection policy names the profile.

## Adoption capabilities

A profile declares adoption capabilities in its descriptor (`profiles[].capabilities`). Each capability is a separate declaration:

| Capability | Allows | Requires |
| --- | --- | --- |
| `adoption.observe` | Reading the live ledgers that an adoption request names, for `plan create --adopt-existing` and `status`. | none |
| `adoption.write` | Applying an adoption plan, recording compatible external-ledger rows, and recovering an interrupted adoption. | `adoption.observe` |
| `adoption.external_file` | Running pending migrations of one external format under their original rules. | `adoption.write`, and `constraints` naming the format: the schema `id` is the source type and `revision` is the format revision. Declare it once per format. |

`migra adapter show` lists the declared adoption capabilities, the external history formats that Migra can read with that profile, and whether the current runtime can use them. `migra adapter check` adds an `adapter.adoption_capabilities` check for each profile that declares adoption; a declaration that breaks the rules above is `unsatisfied`.

When the profile lacks a capability, Migra returns `unsupported` before it builds any provider request.

## History readers

A history reader interprets one external format, identified by its source type and format revision. Readers are part of the CLI; provider adapters never supply them. Migra has three, all at format revision 1:

| Source type | Reads | Database | Code in `crates/migra-cli/src` |
| --- | --- | --- | --- |
| `mapped.table` | Any ledger described by a table map | PostgreSQL, SQLite, D1 | `history_table.rs` |
| `sqlx` | SQLx 0.8.6 `_sqlx_migrations` | PostgreSQL, SQLite | `history_sqlx.rs` |
| `wrangler.d1` | Wrangler's D1 ledger | D1 | `history_wrangler.rs` |

To add a reader:

1. Name the ledger tables, columns and scalar types that a provider must read (`LedgerObservationSpec`).
2. Convert the observed rows into normalized evidence.
3. Add its source type to `BuiltinProfile::history_sources` in `execution_profile.rs` for each SQLite or D1 provider that can read it. Planning and `migra adapter show` both follow that list.

An adoption plan pins the execution profile, the evidence schema, each source's format revision and normalization revision, and the runtime artifact. [Adopt existing databases and their history](adoption.md) describes the inputs.

## Adoption write contract

A provider that declares `adoption.write` must meet these rules:

- **Single transaction.** The baseline, the Migra receipt of the original request, and any compatible external-ledger rows are written in one transaction. A failure leaves none of them.
- **Locking and conflicts.** Before writing, the provider compares the live schema, the Migra authority and every adopted ledger with the values fixed in the plan, inside the same transaction that writes. Any difference is a conflict, and nothing is written. The provider never retries with newer values; the operator creates a new plan.
- **Original request lookup.** Given the original request ID, the provider returns the receipt that request already wrote, without writing again. If the outcome of a transaction is unknown, the provider reports it as unknown and Migra recovers it through this lookup.

## stdio adapters

stdio protocol v1 carries only the existing read methods. Migra refuses a ledger observation request for a stdio adapter before it launches the program (`adoption.stdio-ledger`). A stdio profile that declares adoption capabilities is shown as ineligible, because v1 has no methods to serve them.
