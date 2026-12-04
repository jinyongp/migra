# Migra

Migra is a CLI for planning, applying, and tracking database migrations. Review a fixed plan before applying it to a selected target, and use the original request ID to recover the result after a retry.

## Install

Use the matching command when a stable installer for your platform is listed in [GitHub Releases](https://github.com/jinyongp/migra/releases). To try a checkout, [build from source](docs/install.md#build-from-source).

**Linux and WSL**

```sh
curl -fsSL https://jinyongp.dev/migra/install.sh | sh
```

**PowerShell**

```powershell
irm https://jinyongp.dev/migra/install.ps1 | iex
```

## First migration draft

Create a draft in an empty directory. This example needs no database or credentials.

```sh
mkdir migration-demo
cd migration-demo
migra init --project-id migration-demo
migra change new --name 'Add order labels'
```

`init` creates `migra.toml` and `migra.lock.json`. Look for `Draft created` and open the TOML file at the printed path.

## Guides

- [Installation and version selection](docs/install.md)
- [PostgreSQL environments, plans, and bootstrap](docs/postgresql.md)
- [Automation, retries, and database fixtures](docs/automation.md)

Run `migra <command> --help` for command options.
