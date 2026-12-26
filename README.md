# Migra

Migra is a CLI for planning, applying, and tracking database migrations. Review a fixed plan before applying it to a selected target, and use the original request ID to recover the result after a retry.

## Install

**Homebrew on macOS and Linux**

```sh
brew install jinyongp/tap/migra
```

**Linux, macOS, and WSL**

```sh
curl -fsSL https://jinyongp.dev/migra/install.sh | sh
```

**PowerShell on Windows, Linux, and macOS**

```powershell
irm https://jinyongp.dev/migra/install.ps1 | iex
```

Both installers support x86-64 and ARM64 on their respective platforms. If your shell cannot find `migra`, use the executable path printed by the installer.

## Update

- Homebrew installations use `brew upgrade jinyongp/tap/migra`.
- Script installations use `migra update`.

See the [installation and update guide](docs/updating.md) for recovery and older installations.

## First migration draft

Create a draft in an empty directory. This example needs no database or credentials.

```sh
mkdir migration-demo
cd migration-demo
migra init --project-id migration-demo
migra change new --name 'Add order labels'
```

`init` creates `migra.toml` and `migra.lock.json`. Look for `Draft created` and open the TOML file at the printed path.

Commit both files. In another clone, run `migra init` without options to go on with the same project.

## Guides

- [Continue in another folder, computer or CI container](docs/continuing.md)
- [PostgreSQL environments, plans, and bootstrap](docs/postgresql.md)
- [SQLite and Cloudflare D1 targets](docs/sqlite-d1.md)
- [Connection policies](docs/connection-policies.md)
- [Migration history and files of an earlier tool](docs/adoption.md)
- [Automation, retries, and database fixtures](docs/automation.md)
- [Database providers and adoption profiles](docs/providers.md)

Run `migra <command> --help` for command options.
