# Connection policies

A connection policy is what the owner of a database lets one Migra home do with it. It belongs to one registered target and scope, names the physical database, and ends at a time. It is a directory of files in the home, never in the repository or in the database. Each home that uses the database needs its own.

`migra target authorize` writes these files. The [file formats](#files-of-a-policy) are for tools that write them without the command.

## Authorize a target

Register the target first, then give the command what only the owner knows.

```sh
# PostgreSQL: the password and the certificate authority of the server
migra target authorize --target "$target_id" --scope orders --graph main \
  --secret-file ~/secrets/orders-password --ca-file ~/secrets/orders-ca.pem \
  --allow-initialize --allow-apply

# SQLite: the directory in which the registered path is
migra target authorize --target "$target_id" --scope orders-db --graph main \
  --root /srv/orders --allow-initialize --allow-apply

# Cloudflare D1: an API token and the IDs of the database
migra target authorize --target "$target_id" --scope orders-db --graph main \
  --secret-file ~/secrets/d1-token --account-id "$account_id" --database-id "$database_id" \
  --allow-initialize --allow-apply
```

The command connects, reads which database it is and whether it has a Migra history, and writes the policy. It changes nothing in the database. If it cannot connect, it writes nothing. Check the physical database ID and the permissions that it prints.

| Option | Meaning |
| --- | --- |
| none | Read the database: `inspect`, `status --live` and planning a change of an existing history. |
| `--allow-initialize` | Let a baseline or adoption plan of this graph start the Migra history. It has no effect on a database that has one. SQLite and D1 take it only together with `--allow-apply`. |
| `--allow-apply` | Apply plans of this graph. |
| `--allow-sql-files <schema.table>` | On PostgreSQL, let plans of this graph run [SQL files](adoption.md#apply-postgresql-sql-files) that are recorded in this history table. Applying them needs `--allow-apply` too. |
| `--allow-roles` | Together with `--allow-sql-files`, let those files [make, change and drop roles](adoption.md#let-files-change-roles). Roles belong to the whole server, so this reaches its other databases. |
| `--valid-for <duration>` | End the policy after this time, such as `12h` or `30d`. The default is 90 days. |
| `--secret-file <path>` | The password of PostgreSQL or the token of D1, without the line break at the end of the file. `-` reads it from standard input. |
| `--ca-file <path>` | The one certificate, as PEM or DER, that signed the PostgreSQL server's certificate. |
| `--address <ip>` | Connect to PostgreSQL at this address. Without it, Migra looks up the connection's `host` each time and uses the first address that accepts a connection. |
| `--root <directory>` | The directory of the SQLite file. The registered path starts there. |
| `--account-id`, `--database-id` | The Cloudflare account and D1 database. |

A CI job can pass the password from its secret store without a file:

```sh
printf %s "$DATABASE_PASSWORD" | migra target authorize --target "$target_id" --scope orders --graph main \
  --secret-file - --ca-file orders-ca.pem --allow-apply --valid-for 1h
```

### Change or renew a policy

Run the command again. The new policy replaces the old one:

- Permissions and `--address` are always taken from the new command. Leave one out to withdraw it.
- The secret, the certificate, `--root` and the D1 IDs stay as they are when you leave them out. If the registered target changed, give them again.
- On PostgreSQL, the graphs of one scope share a policy. If the old policy has not ended, another graph keeps its permission to apply plans, now until the new policy ends. The output lists such graphs.
- On SQLite and D1, a plan belongs to the policy it was made with. Create the plan again after you change the policy (`target.registration-changed`).

To withdraw everything, delete the policy directory.

### If the command stops

| Name | What to do |
| --- | --- |
| `connection.…`, `target.schema-missing` | See the tables for [PostgreSQL](postgresql.md#if-migra-cannot-use-the-connection) and [SQLite and D1](sqlite-d1.md#if-migra-cannot-use-the-database). |
| `authorize.no-history` | The database has no Migra history. Add `--allow-initialize`, or check that this is the right database. |
| `authorize.other-project`, `authorize.other-scope` | The history in the database belongs to another project, or on SQLite and D1 to another scope or graph. |
| `authorize.other-database` | The history says that it belongs to another D1 database. The database is a copy. |
| `authorize.history-unreadable` | Migra's tables are there, but the user may not read them, they are damaged, or a newer Migra made them. |
| `authorize.secret-required`, `authorize.ca-required`, `authorize.root-required`, `authorize.database-required` | There is no earlier value to keep. Give the option. |
| `authorize.secret-file`, `authorize.secret-empty`, `authorize.ca-file`, `authorize.root`, `authorize.address`, `authorize.database-id`, `authorize.valid-for`, `authorize.sql-file-table` | The value of this option cannot be read or used. |
| `authorize.one-certificate` | The file has several certificates. Keep only the authority that signed the server's certificate. |
| `authorize.loopback-address` | A connection [without TLS](postgresql.md#connect-without-tls-on-this-machine) must be on this machine. |
| `authorize.initialize-needs-apply` | On SQLite and D1, starting the history needs `--allow-apply` too. |
| `authorize.roles-need-sql-files` | Only SQL files can change roles. Add `--allow-sql-files`. |
| `authorize.unused-…` | This kind of database does not use the option. |
| `authorize.locked-profile`, `authorize.signed-profile` | The project's lock or the installed Migra does not have the profile. [Update Migra](updating.md) and the lock. |
| `authorize.policy-files` | Migra could not write in its home. A policy that was there may be incomplete; run the command again. |

## Files of a policy

The directory is `connection-policies/<key>/` in the project's host state, which is `~/.migra` unless the project was set up elsewhere. Every directory has mode `0700` and every file `0600`.

| File | For | Contents |
| --- | --- | --- |
| [`policy.json`](#policyjson) | PostgreSQL | The policy. |
| `ca.der` | PostgreSQL | The certificate authority that signed the server certificate, in DER form. |
| `credentials/password` | PostgreSQL | The password of the connection's `user`, without a line break at the end. |
| [`sql-file-policy.json`](#sql-file-policyjson) | PostgreSQL | The history table of SQL files. |
| [`external-history-policy.json`](#external-history-policyjson) | PostgreSQL | History tables outside the scope. Only the operator writes this file. |
| [`atomic-policy.json`](#atomic-policyjson) | SQLite and D1 | The policy. |
| `d1.json`, `d1.token` | D1 | `account_id` and `database_id`, and the bearer token. |

`<key>` and one field of `policy.json` are digests of small JSON documents. The keys are in alphabetical order and there are no spaces.

```sh
digest() { printf '%s\0%s' "$1" "$2" | sha256sum | cut -d ' ' -f 1; }

# <key>
digest migra/connection-policy-path/1/jcs-rfc8785-v1 '{"project":"shop","scope":"orders","target":"target:…"}'

# requested_scope: the scope's selector, whose byte_length is the length of this JSON text
digest migra/data/1/jcs-rfc8785-v1 '{"names":["public"],"type":"postgresql.schemas","version":1}'
```

`migra target show "$target_id" --output json` has the `record_ref` and `revision` of the target, which every policy file repeats. Registering a changed target gives new values, and the old policy stops working.

### policy.json

```json
{
  "project_id": "shop",
  "scope_id": "orders",
  "target": {
    "registered_target_id": "target:…",
    "binding": {"kind": "migra.target_record", "format_revision": 1, "digest": "sha256:…", "byte_length": "…"},
    "binding_revision": "catalog:…",
    "profile": {"adapter_id": "migra.postgres", "profile_id": "postgres-tcp-v1", "…": "…"},
    "requested_scope": {"kind": "migra.data", "format_revision": 1, "digest": "sha256:…", "byte_length": "60"},
    "expected_identity": {"kind": "database", "physical_target_id": "postgresql:…", "authority_presence": "present", "target_incarnation": "orders-1"}
  },
  "address": "192.0.2.10",
  "certificate_authority": {"digest": "sha256:…", "byte_length": "…"},
  "trust_ref": "orders-ca",
  "secret_ref": "orders-password",
  "credential_provider_id": "local",
  "secret_provider": {"kind": "migra.data", "format_revision": 1, "digest": "sha256:…", "byte_length": "…"},
  "minimum_server_version": 180000,
  "valid_until": "2027-01-01T00:00:00Z",
  "bootstrap": {"graph_id": "main", "incarnation": "orders-1"},
  "dispatch_graphs": ["main"]
}
```

- `target.binding` is the target's `record_ref` and `target.binding_revision` is its `revision`.
- `target.profile` is the whole `postgres-tcp-v1` entry of `profiles` in `migra.lock.json`.
- `target.expected_identity` names the physical database, so that a connection that reaches another server is refused. `target_incarnation` is the name of the history in the database.
- `address` is the IP address to connect to. The server certificate is checked against the connection's `host`. Without `address`, Migra looks up `host` each time it connects.
- `certificate_authority` is the SHA-256 digest and size of `ca.der`. Only a connection without TLS leaves it out, and then `address` must be `127.0.0.1` or `::1`.
- `trust_ref`, `secret_ref` and `credential_provider_id` repeat the connection's `trust_ref` (or `policy_ref` without TLS), `reference` and `provider`.
- `secret_provider` identifies where the password is kept. For the local file, use the profile's `runtime_manifest`.
- `minimum_server_version` is a `server_version_num` of PostgreSQL 17 or 18, such as `170000`. It also fixes the major version.
- `bootstrap` lets a baseline or adoption plan of one graph start the history. Choose a new `incarnation` for each new database, and repeat it in `expected_identity`. The policy then also works after the history exists. With `authority_presence` set to `absent` and no `target_incarnation`, it works only before that.
- `dispatch_graphs` lists the graphs that may apply plans.

This query gives the physical ID when the connection user runs it:

```sql
SELECT 'postgresql:' || encode(sha256(
         convert_to('migra/postgresql-database-identity/1', 'UTF8') || '\x00'::bytea
         || int8send(system_identifier) || substring(int8send(d.oid::int8) FROM 5)), 'hex')
FROM pg_control_system(), pg_database AS d
WHERE d.datname = current_database();
```

### sql-file-policy.json

```json
{
  "format_revision": 1,
  "target_binding": {"kind": "…", "format_revision": 1, "digest": "…", "byte_length": "…"},
  "target_revision": "…",
  "graph_id": "main",
  "valid_until": "2027-01-01T00:00:00Z",
  "ledger": {"schema": "public", "table": "schema_version"}
}
```

`target_binding` and `target_revision` are the target's `record_ref` and `revision`. A missing file allows no SQL file. Add `"roles": true` to let the files change roles. Apply reads the file again (`apply.sql-file-policy`, `apply.sql-file-roles`).

### external-history-policy.json

This file lets an adoption read [history tables outside the scope](postgresql.md#read-history-tables-outside-the-scope). `migra target authorize` neither writes nor removes it.

```json
{
  "format_revision": 1,
  "target_binding": {"kind": "…", "format_revision": 1, "digest": "…", "byte_length": "…"},
  "target_revision": "…",
  "graph_id": "main",
  "valid_until": "2027-01-01T00:00:00Z",
  "tables": [
    {"schema": "legacy", "table": "schema_migrations", "columns": ["version", "dirty"]}
  ]
}
```

`tables` lists at most 16 tables, each with the columns Migra may read; `_migra` is never allowed. A malformed file is refused, and an expired file or one of another target or graph is denied.

### atomic-policy.json

```json
{
  "format_revision": 1,
  "profile": {"adapter_id": "migra.sqlite", "profile_id": "sqlite-local-v1", "…": "…"},
  "target_binding": {"kind": "…", "format_revision": 1, "digest": "…", "byte_length": "…"},
  "target_revision": "…",
  "graph_id": "main",
  "incarnation": "orders-1",
  "valid_until": "2027-01-01T00:00:00Z",
  "initialize": true,
  "write": true,
  "endpoint": {
    "kind": "sqlite",
    "root": "/srv/orders",
    "file": {"kind": "posix", "device": 2096, "inode": 81412, "birthtime_ns": 1798243200000000000}
  }
}
```

- `profile` is the whole entry of the connection's `profile_ref` in `migra.lock.json`.
- `incarnation` is the name of the history in the database, or the name that a new one gets.
- `initialize` allows starting the history. `write` allows every write, also that one.
- For SQLite, `endpoint.root` is the approved absolute directory and `endpoint.file` is the native identity of the file. A replaced file has another one.
- For D1, `endpoint` is `{"kind": "d1", "database": {"account_id": "…", "database_id": "…"}, "provider": "local", "reference": "orders-d1"}` with the connection's `provider` and `reference`. `d1.json` holds the same `account_id` and `database_id`.
