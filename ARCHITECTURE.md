# Migra architecture

## Scope and evidence

This document is for contributors who need to know where Migra's responsibilities
live before changing code. It covers the `migra` CLI, the native installer, the
local state they own, the state they create inside target databases, and the
release path that feeds `migra update`.

It describes **implemented code at revision `12dcf78`** (branch `develop`), read
statically. It does not describe an observed production deployment. Release and
Pages workflows are described as configured, not as observed runs. User-facing
behavior is documented in [README.md](README.md) and [docs/](docs/).

Claims cite source paths. Statements marked *(inferred)* are conclusions drawn from
code structure rather than read directly; open questions are listed at the end.

## System context

Migra plans, applies, and tracks database migrations. An operator reviews a fixed
plan before applying it to a selected target, and can recover the original result
of an apply by its request ID after a retry or lost response.

```mermaid
flowchart LR
  operator([Operator / automation])
  owner([Host owner])
  subgraph host[Developer or CI machine]
    migra[migra CLI]
    state[(~/.migra<br/>local state)]
    project[(Project checkout<br/>migra.toml, migra.lock.json, change.toml)]
  end
  pg[(PostgreSQL target)]
  sqlite[(SQLite file target)]
  d1[(Cloudflare D1<br/>REST API)]
  ext[[Trusted external programs<br/>writers, stdio adapters]]
  pages[jinyongp.dev/migra<br/>update.json, installers]
  gh[GitHub Releases<br/>release assets]

  operator -- "commands; text/JSON/JSONL results" --> migra
  owner -- "migra target authorize" --> migra
  owner -- "program and runner registrations" --> state
  migra -- "reads/writes with revision checks" --> project
  migra -- "catalogs, objects, receipts" --> state
  migra -- "TLS 1.2/1.3, explicit CA;<br/>plaintext to loopback only" --> pg
  migra -- "rusqlite transactions" --> sqlite
  migra -- "HTTPS batch query, bearer token" --> d1
  migra -- "spawn, JSON over stdio" --> ext
  migra -- "migra update: fetch index" --> pages
  migra -- "migra update: fetch assets" --> gh
```

| Actor / system | Relationship | Evidence |
|---|---|---|
| Operator or automation | Runs `migra` commands and reads text, JSON, or JSONL output. | `crates/migra-contracts/src/output.rs:10-13`, [docs/automation.md](docs/automation.md) |
| Host owner | Runs `migra target authorize`, which connects, identifies the database and writes the connection policy and owner-only credential files under the host state directory. Migra never discovers credentials from the environment. | [docs/connection-policies.md](docs/connection-policies.md), `crates/migra-cli/src/authorize_command.rs`, `crates/migra-host/src/credential_files.rs:1-2` |
| PostgreSQL | Migration target reached with `tokio-postgres` over required TLS, or in plaintext at a loopback address when both the project and the owner's policy say so. | `crates/migra-adapter-postgres/src/driver.rs:116-177,235-267`, `crates/migra-cli/src/plan_observation.rs:200-212` |
| SQLite | Migration target opened as a local file with `rusqlite`. | `crates/migra-adapter-sqlite/src/lib.rs:36-107` |
| Cloudflare D1 | Migration target reached through `POST /client/v4/accounts/{account}/d1/database/{db}/query`. Migra reads Wrangler's configuration, migration files, and ledger itself and never runs Wrangler. | `crates/migra-adapter-d1/src/lib.rs:88-93,141-194`, `crates/migra-cli/src/history_wrangler.rs:1-8` |
| Trusted external programs | External writers and stdio adapters, run only when registered and pinned by SHA-256. | `crates/migra-host/src/trusted_program.rs:47-50,156-206,281-301` |
| jinyongp.dev and GitHub Releases | Source of the update index and release assets for `migra update`. | `crates/migra-cli/src/update_command.rs:42-43` |

## Runtime structure

### Executables

| Executable | Crate | Responsibility |
|---|---|---|
| `migra` | `migra-cli` | The product CLI. Each invocation is one foreground process that admits one command, dispatches it once, and writes one result (`crates/migra-cli/src/session.rs:1-2`). |
| `migra worker serve` | `migra-cli` (same binary) | An operator-started, long-running runner that executes detached applies. It is not spawned by `migra` itself (`crates/migra-cli/src/help.rs:221`, `crates/migra-cli/src/worker_command.rs:620-830`). |
| `migra-install` | `migra-installer` | Installs or updates a verified native bundle into `~/.migra`. `migra update` runs it as a child (`crates/migra-cli/src/update_command.rs:331-345`). |
| `migra-selector` | `migra-installer` | Windows-only forwarder to the selected installed program; a stub elsewhere (`crates/migra-installer/src/selector.rs:3-22,51-54`). |

The built-in PostgreSQL, SQLite, and D1 adapters are linked into `migra` behind
the `native-local` feature (`crates/migra-cli/Cargo.toml`). Commands that need
I/O run inside a per-invocation **current-thread** tokio runtime
(`crates/migra-cli/src/main.rs:261-263`); the workspace does not enable tokio's
multi-thread runtime (`Cargo.toml`).

### Data stores

| Store | Location | Owner | Contents |
|---|---|---|---|
| Project documents | Project checkout | `migra-authoring`, `migra-cli`, written through `migra-store` | `migra.toml` (sources, scopes, graphs, environments, adapters, connections), `migra.lock.json` (pinned compiler, writers, profiles, schema closure, optional CLI pin), `change.toml` drafts (`crates/migra-contracts/src/documents.rs:8-81`, `crates/migra-contracts/src/commands.rs:404-428`). |
| Runtime catalog | `~/.migra/runtime.sqlite` | `migra-catalog` | Machine-level records such as installations and selections (`crates/migra-cli/src/local_initialization.rs:284-292`). |
| Project catalog | `~/.migra/project-<sha256>.sqlite` | `migra-store` over `migra-catalog` | Drafts, request receipts, plan, activation and run references, environments, targets, bindings, waivers, squashes, pins, tombstones (`crates/migra-contracts/src/storage.rs:562-588`). |
| Object store | `~/.migra/objects/object-<digest>/{payload,marker.json}` | `migra-store` | Artifact bytes referenced from catalog rows. Bytes become authoritative only after the catalog and pin commit (`crates/migra-store/src/lib.rs:1-2`, `crates/migra-store/src/objects.rs:1-4`). |
| Host authorization | `~/.migra` registered host state | `migra target authorize` or the host owner (written), `migra-host` (read) | Connection policies: `policy.json`, `ca.der`, and `password` for PostgreSQL; `atomic-policy.json` for SQLite and D1, with `d1.json` and `d1.token` for D1. Trusted-program `policy.json`. Runner `enrollment.json`. (`crates/migra-host/src/connection_policy.rs`, [docs/connection-policies.md](docs/connection-policies.md) "Files of a policy", `crates/migra-host/src/trusted_program.rs:156-206`, `crates/migra-cli/src/worker_command.rs:96-103`). |
| Target authority | Inside each target database | Target adapters | PostgreSQL schema `_migra`; SQLite/D1 tables `_migra_*`. See [Target-side state](#target-side-state). |

The state root is `$HOME/.migra` on Unix and `home_dir()/.migra` on Windows; Migra
does not use XDG or AppData paths (`crates/migra-cli/src/initialization_command.rs:464-470`).
The source and state roots must not contain each other
(`crates/migra-cli/src/request_command.rs:61-62`). Both catalogs use the generic
`migra.sqlite.catalog/v1` layout (`catalog_meta`, `catalog_rows`, `catalog_edges`)
with WAL and `synchronous=FULL` (`crates/migra-catalog/src/profile.rs:18-37`,
`crates/migra-catalog/src/sqlite/mod.rs:340,480`).

## Crate layering

The workspace is a strict layered library graph. Only `migra-cli` and
`migra-installer` produce executables. The allowed internal edges are enforced by
`crates/migra-contracts/tests/workspace_boundary.rs:61-164` on all six release
targets (`:580`). The workspace forbids `unsafe` code (`Cargo.toml`); the one
exception is `migra-platform-sys`, which holds the native calls
(`crates/migra-platform-sys/Cargo.toml`).

```mermaid
flowchart BT
  core[migra-core<br/>pure migration semantics]
  contracts[migra-contracts<br/>protocol, codecs, registry]
  app[migra-app<br/>use cases and ports]
  platform[migra-platform<br/>fs, process, IPC]
  sys[migra-platform-sys<br/>owned native handles]
  presentation[migra-presentation]
  catalog[migra-catalog]
  authoring[migra-authoring]
  store[migra-store]
  release[migra-release]
  host[migra-host]
  sqlschema[migra-sqlite-schema]
  pgad[migra-adapter-postgres]
  sqlitead[migra-adapter-sqlite]
  d1ad[migra-adapter-d1]
  cli[migra-cli<br/>bin: migra]
  installer[migra-installer<br/>bin: migra-install, migra-selector]

  contracts --> core
  app --> contracts
  platform --> sys
  presentation --> contracts
  catalog --> contracts & platform
  authoring --> app
  store --> app & catalog
  release --> catalog
  host --> app & release
  sqlschema --> contracts
  pgad --> app & platform
  sqlitead --> sqlschema & platform
  d1ad --> app & sqlschema
  cli --> authoring & store & host & pgad & sqlitead & d1ad & presentation
  installer --> release & presentation
```

The diagram shows the main edges and omits transitive ones (for example, most
crates also depend directly on `migra-core` and `migra-contracts`).

| Layer | Crates | Rule |
|---|---|---|
| Semantics | `migra-core` | No database, serialization, process, or filesystem dependency. Raw records stay distinct from validated data (`crates/migra-core/src/lib.rs:1-2`). |
| Contracts | `migra-contracts` | Wire formats, codecs, the embedded command registry (`catalog/registry.json`), diagnostics, and conformance tests. Runtime codecs stay offline (`crates/migra-contracts/tests/dependency_boundary.rs`). |
| Application | `migra-app` | Use cases and port traits: `TargetAdapter`, `SecretProvider`, `WriterPort`, `RunnerPort`, `AuthoringPort`, storage (`crates/migra-app/src/execution.rs:306,509,560,667`, `crates/migra-app/src/authoring.rs:127`). |
| Providers | `migra-authoring`, `migra-store`, `migra-catalog`, `migra-host`, `migra-release`, adapters | Implement ports against TOML, SQLite catalogs, object files, host authorization, release assets, and databases. |
| OS boundary | `migra-platform`, `migra-platform-sys` | Files, processes, IPC, and native handles. |
| Composition | `migra-cli`, `migra-installer`, `migra-presentation` | Argument binding, dispatch, and terminal/JSON presentation. |

## Command flow

```mermaid
flowchart LR
  main[main.rs<br/>invocation id, registry,<br/>codecs, inputs] --> admit[parse::admit<br/>argv scan and bind]
  admit -- rejected --> reject[pipeline::reject_admission]
  admit --> static[pipeline::execute_static<br/>help, version, metadata]
  static -- runtime --> rt[runtime callback in main.rs]
  rt --> update[update_command]
  rt --> docs[documents]
  rt --> tokio[current-thread tokio runtime]
  tokio --> req[request_command]
  tokio --> init[initialization_command]
  tokio --> env[environment_command<br/>plan, apply, adapter, worker, ...]
  env --> usecases[migra-app use cases<br/>UseCaseResult::assess]
```

- `main` allocates an invocation ID, loads the built-in registry and diagnostic
  catalog, and reads native inputs (`crates/migra-cli/src/main.rs:49-79`).
- Admission parses `--output`, color, and the selected command
  (`crates/migra-cli/src/parse.rs:291-339`). Static commands are answered by
  discovery without the runtime (`crates/migra-cli/src/pipeline.rs:541-573`).
- Runtime commands are routed in `crates/migra-cli/src/main.rs:140-333`. Most
  project commands go through `environment_command`
  (`crates/migra-cli/src/environment_command.rs:35`), which calls the command
  modules and `migra-app` readers and assesses results through
  `migra_app::UseCaseResult::assess` (`:2288`).
- Output is delivered once per invocation. The only streaming path is
  `run events --follow --output jsonl` (`crates/migra-cli/src/environment_command.rs:46-96`).

## Plan, apply, and recovery

```mermaid
sequenceDiagram
  actor Op as Operator
  participant CLI as migra
  participant Cat as Project catalog + objects
  participant T as Target (_migra authority)

  Op->>CLI: plan create
  CLI->>T: observe (read-only)
  CLI->>Cat: publish plan, activation, RequestReceipt
  Op->>CLI: apply --plan P --request-id R
  CLI->>Cat: look up receipt R (same meaning → stored result, different → conflict)
  CLI->>T: lock/CAS authority, admit, reserve, apply, record journal entry for R
  CLI->>Cat: complete receipt R → result artifact
  Note over CLI,T: Response lost or outcome unknown
  Op->>CLI: request show R / run reconcile
  CLI->>Cat: find run from receipt R
  CLI->>T: read journal by R (authoritative)
  CLI->>Cat: project run to its terminal state
```

- Plan IDs are `plan:sha256(request)` and run rows are
  `migra.run.<run:sha256(request)>` (`crates/migra-cli/src/plan_publication.rs:38-43`,
  `crates/migra-cli/src/run_store.rs:42-52`). Plan creation writes the plan, the
  activation, and the receipt together (`crates/migra-cli/src/plan_publication.rs:755-765`).
- A repeated request ID with the same meaning returns the stored record; a
  different meaning is a conflict (`crates/migra-cli/src/run_store.rs:362-381`).
- Receipts exist locally and in the target. Reconciliation treats the target
  journal as authoritative and uses the local receipt to locate the run
  (`crates/migra-cli/src/apply_command/reconcile.rs:1,290-316`).

### Adopting an existing database

`plan create --adopt-existing` fixes the business schema of a database that already
has tables, and optionally the history another tool kept there. Applying that plan
creates Migra's authority without touching business objects. The user-facing rules
are in [docs/adoption.md](docs/adoption.md); the pieces live here:

- `crates/migra-cli/src/execution_profile.rs` lists the built-in SQLite and D1
  profiles, routes a connection to its provider, and states which adoption
  capabilities each profile declares. Capability rules are in
  `crates/migra-app/src/adoption.rs`.
- `crates/migra-cli/src/history_input.rs` captures the files an adoption request
  names, so a fixed plan never rereads the originals. `history_table.rs`,
  `history_sqlx.rs`, and `history_wrangler.rs` beside it interpret mapped tables,
  SQLx ledgers, and Wrangler D1 ledgers.
- `crates/migra-cli/src/bootstrap_plan.rs` builds the adoption plan for every
  target. PostgreSQL schema evidence comes from
  `crates/migra-adapter-postgres/src/catalog.rs`, SQLite and D1 evidence from
  `crates/migra-sqlite-schema/src/catalog.rs`.
- Apply compares the live schema and every adopted ledger with the plan inside the
  transaction that creates the authority, and refuses on any difference
  (`crates/migra-adapter-postgres/src/ledger.rs:413`,
  `crates/migra-sqlite-schema/src/journal.rs:221`).

After adopting a Wrangler binding, `plan create --wrangler-next` fixes one pending
Wrangler file and `--wrangler-through` all of them up to a name
(`crates/migra-cli/src/atomic_target/external_file.rs`). The files are first replayed
on an in-memory SQLite shadow (`crates/migra-adapter-sqlite/src/shadow.rs`). Apply
then runs the files, their rows in Wrangler's ledger, and Migra's own records as one
guarded D1 batch (`crates/migra-sqlite-schema/src/external_file.rs`). The last file is
the published `migra.sqlite.migration.file` payload; the files before it are listed in
the plan's open history document, so the payload's schema stays as released.

### Detached applies and the worker

`apply --detach --runner <id>` does not start a process. It writes a
`migra.worker_assignment.<run>` record by compare-and-swap
(`crates/migra-cli/src/apply_command.rs:99-102`,
`crates/migra-cli/src/worker_command.rs:545-614`). A separately started
`migra worker serve` loads its enrollment, polls the project catalog every 150 ms
for reserved runs assigned to it, and runs the apply in-process
(`crates/migra-cli/src/worker_command.rs:653-818`). When an attempt fails because
the catalog is busy or a dependency is unreachable, the worker retries it with a
growing delay, but only while the run is still reserved
(`crates/migra-cli/src/worker_command.rs:797-808,839-846`).

The worker also serves a **control IPC endpoint that carries only a liveness
probe** (`worker show --live`), not job dispatch
(`crates/migra-cli/src/worker_command.rs:213-244,848-908`):

| Platform | Transport | Peer check |
|---|---|---|
| Linux | Abstract-namespace Unix socket `migra.control.v1.<hex>` | `SO_PEERCRED` uid equals `geteuid` |
| macOS | Pathname Unix socket under the owner's directory | Peer uid equals `geteuid` |
| Windows | Duplex named pipe | Peer user SID equals owner SID |

Frames are length-prefixed and capped at 64 KiB by the platform and 16 KiB by the
CLI (`crates/migra-platform/src/unix/ipc.rs:23-24,132-186`,
`crates/migra-platform/src/windows/ipc.rs:37-140`,
`crates/migra-cli/src/worker_command.rs:50`).

### External programs

Migra runs two kinds of external programs, both through `migra-host`'s trusted
program path (`crates/migra-host/src/trusted_program.rs`):

- **Writers** (`WriterKind::External`) are pinned in `migra.lock.json`. Migra sends
  one JSON input on stdin and verifies one JSON reply on stdout
  (`crates/migra-cli/src/writer_command.rs:212-357`).
- **Stdio adapters** are third-party adapters installed from a local bundle with
  `migra adapter install`. They speak newline-delimited JSON-RPC 2.0 (protocol
  major 1, 1 MiB frames) for `observe`, `compile`, and `inspect`
  (`crates/migra-cli/src/adapter_command.rs:55-77,306-325`,
  `crates/migra-host/src/trusted_program/adapter_session.rs:40-213`,
  `crates/migra-contracts/src/execution.rs:813-824`).

Before launch, Migra checks the owner's registration in
`<state>/trusted-programs/<digest>/policy.json`, verifies the program's SHA-256 and
length, and holds those exact bytes while it runs: a sealed memory file on Linux, a
private staged copy on macOS, a pinned file on Windows. The child receives only the
environment Migra passes (`crates/migra-host/src/trusted_program.rs:156-206,281-331`,
`crates/migra-platform/src/unix/executable.rs`,
`crates/migra-platform/src/unix/apple_executable.rs`,
`crates/migra-platform/src/windows/executable.rs`,
`crates/migra-platform/src/unix/process.rs:143-167`).

*(inferred)* Built-in adapters run in-process for every operation; stdio adapters
are used for inspection and compilation, not for applying changes.

## Target-side state

| Target | Objects created by Migra | Concurrency control |
|---|---|---|
| PostgreSQL | Schema `"_migra"` with `REVOKE ALL FROM PUBLIC`; tables `authority` (singleton with `revision`, `physical_target_id`, `target_incarnation`, `bootstrap_request`), `records` (`admission`, `reservation`, `run`, `effect`), and `journal` (keyed by `request_id`) (`crates/migra-adapter-postgres/src/ledger.rs:28-39`). | Database-wide `pg_try_advisory_lock(1296648018, 1)` plus CAS on `revision` that advances `authority.revision` (`crates/migra-adapter-postgres/src/guard.rs:9-13`, `crates/migra-adapter-postgres/src/ledger/records.rs:16-22`). |
| SQLite and D1 | Tables `_migra_head` (`owner`, `bootstrap`, `authority`, `schema_version`), `_migra_run`, `_migra_request`, and `_migra_guard` (`crates/migra-sqlite-schema/src/journal.rs:5-10`). Bootstrap requires an otherwise empty database; D1's `_cf_KV` is allowed. Adoption instead requires the schema and ledgers its plan fixed (`:201-240`). | Each batch asserts owner and authority through `_migra_guard` inserts that violate `CHECK(id = 1)` on failure, then increments `authority` (`crates/migra-sqlite-schema/src/journal.rs:180-199,318-389`). |

"Authority" is a monotonic counter inside the target. "Generation" is a local
catalog concept (`catalog:{incarnation}:{counter}`,
`crates/migra-catalog/src/sqlite/mod.rs:276-279`).

## Distribution and update

| Channel | Path | Evidence |
|---|---|---|
| Script installers | `install.sh` / `install.ps1` from `jinyongp.dev/migra` | [README.md](README.md) |
| `migra update` | Fetches `https://jinyongp.dev/migra/update.json`, then the target bundle from GitHub Releases. Checks manifest format, product, stable semver, no downgrade, bundle descriptor, and per-asset SHA-256 and length while streaming. Then runs `migra-install install --update`. | `crates/migra-cli/src/update_command.rs:42-43,278-345,443-565` |
| Homebrew | Detected from the `libexec/` layout; `migra update` refuses and defers to `brew upgrade`. | `crates/migra-cli/src/homebrew.rs:23-28`, `crates/migra-cli/src/update_command.rs:232-233` |

Asset redirects are followed only to GitHub asset hosts, within four requests in total
(`crates/migra-cli/src/update_command.rs:600-627`).

GitHub Actions workflows ([.github/workflows](.github/workflows)) as configured:

- `verify.yml` runs on pushes to `main` and on pull requests to `develop` and `main`:
  contract checks, native builds and tests, installers, PostgreSQL integration, a
  release candidate build, and the Homebrew tap check. A new push replaces the run
  of the one before. Test jobs reuse compiled dependencies; release builds never do.
  The D1 journey runs on workerd, the engine of D1, which `scripts/d1-engine` serves
  behind the REST endpoint; it does not prove the limits or permissions of the service.
- `release.yml`, `pages.yml`, and `homebrew.yml` are manual; the last two take a
  published release tag. Release builds and verifies the six targets and publishes
  through Releaseway only when its `publish` input is set;
  Pages publishes `update.json` and the installers and verifies the served digests;
  Homebrew publishes the tap formula. None triggers another.
- `native-check.yml` is manual and runs native packaging and macOS PostgreSQL checks.

A stable release build also updates from published releases with
`scripts/test-cli-update.py`: from v0.2.1 through the installer, and from v0.3.0
through its own `migra update`. After publishing a release, add its bundle descriptor
and executable digests to `RELEASES` in that script and a `--from <version>` line to
`release.yml`, so the next release is checked against the state it leaves.

## Evidence and open questions

**Observed** facts in this document come from the cited source files. The crate
boundaries come from the boundary test, not from manifests alone.

**Inferred:**

- Stdio adapters are not used for apply; built-in adapters cover execution.
- Update trust rests on TLS to `jinyongp.dev` and GitHub plus manifest digests.
  `ArtifactSignature` types exist (`crates/migra-contracts/src/release.rs:775-795`),
  but no signature verification was traced in the update path.

**Unknown:**

- No CLI command writes `trusted-programs/*/policy.json` or `runners/*/enrollment.json`
  in production code; only tests do. Who provisions them, and how, is undocumented.
- Whether diagnostics and run event journals are persisted, and where.
- Windows-specific process spawning and state-root details beyond `home_dir()/.migra`.
- What supervises a worker that dies, beyond the liveness probe.

There are no ADRs in the repository.
