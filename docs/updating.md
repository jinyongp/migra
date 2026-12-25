# Update Migra

If you installed with Homebrew, run `brew upgrade jinyongp/tap/migra`.

If you installed with the official script, run `migra update` from any directory. It selects the current stable release using your existing installation directories.

After the update, continue in the same checkout. A compatible CLI can create new plans with your existing `migra.lock.json`. Each plan records the exact runtime that created it. Plans, runs and workers keep their original execution requirements and retained resources. Only the version that created a plan can start it, so create a new plan for one that was not applied before the update.

Migra 0.5.0 and older kept the history of a database only in the home that changed it. The next `apply` from that home records it in the database, and from then on you can [continue from another folder or home](continuing.md#databases-that-an-older-migra-manages). After that, older versions cannot change a SQLite or D1 database, so update every home that uses it first.

If an update was interrupted, run `migra update` again. Migra checks for an interrupted selection before looking for a newer release. An unsupported storage format blocks the selection change and requires a compatible release.

## Update from v0.2.1

Updates are supported from v0.2.1 onward. v0.2.1 has no `migra update` command, so run the official installation script in update mode once.

**Linux and macOS**

```sh
curl -fsSL https://jinyongp.dev/migra/install.sh | sh -s -- --update
```

**PowerShell**

```powershell
& ([scriptblock]::Create((irm https://jinyongp.dev/migra/install.ps1))) -Update
```

Then use `migra update` for subsequent releases.

## Replace v0.1.0 or v0.2.0

These two versions cannot be updated. A newer installer stops with `compatible-installation-catalog` and leaves the installation as it was. They also could not pin their own CLI, so their projects contain drafts but no plans or runs to carry over.

Move the old state and command aside, then install the current release.

```sh
mv ~/.migra ~/.migra-old
mv ~/.local/bin/migra ~/.local/bin/migra-old
curl -fsSL https://jinyongp.dev/migra/install.sh | sh
```

On Windows, move `.migra` and `.local\bin\migra.exe` in your user profile, then run the PowerShell installation command.

Next, initialize each project again with its original `project_id` and restore your configuration.

```sh
mv migra.toml migra.toml.old
mv migra.lock.json migra.lock.json.old
migra init --project-id "$project_id"
mv migra.toml.old migra.toml
```

Pin the new CLI. `migra lock check --cli --output json` exits with status 5 before the first pin and still returns `data.lock_revision`.

```sh
migra lock update --cli "$version" --if-revision "$lock_revision"
```

Draft records stay in the old state. Your change files are still in the project, so register each one again.

```sh
migra change new --name 'Add order labels' --source-file changes/order-labels.toml
```

After the project works, you can delete `~/.migra-old`, `~/.local/bin/migra-old` and `migra.lock.json.old`.

## Update from verified local assets

Copy the release assets for your platform and obtain the SHA-256 of `update.json` from your trusted release source.

```sh
migra update --assets-dir "$release_assets" --update-sha256 "sha256:$update_digest"
```

The directory needs the update index, the platform's bundle descriptor and all assets listed in that descriptor.

## Recover a migration result

Use the original request ID to find the run, then reconcile it.

```sh
migra request show "$request_id" --output json
migra run reconcile "$run_id" --output json
```

Reconciliation uses the original plan and runtime references. A completed run returns its saved receipt. An unresolved run uses the current read authorization for its original target to look up the result. Keep the request and run IDs while the result is unknown. [Automation and retries](automation.md#recover-an-original-result)
