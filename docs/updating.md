# Update Migra

If you installed with Homebrew, run `brew upgrade jinyongp/tap/migra`.

If you installed with the official script, run `migra update` from any directory. It selects the current stable release using your existing installation directories.

After the update, continue in the same checkout. A compatible CLI can create new plans with your existing `migra.lock.json`. Each plan records the exact runtime that created it. Plans, runs and workers keep their original execution requirements and retained resources.

If an update was interrupted, run `migra update` again. Migra checks for an interrupted selection before looking for a newer release. An unsupported storage format blocks the selection change and requires a compatible release.

## Update from v0.2.1

Once the stable distribution includes the updater, use the official installation script in update mode to transition from v0.2.1.

**Linux and macOS**

```sh
curl -fsSL https://jinyongp.dev/migra/install.sh | sh -s -- --update
```

**PowerShell**

```powershell
& ([scriptblock]::Create((irm https://jinyongp.dev/migra/install.ps1))) -Update
```

Then use `migra update` for subsequent releases.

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
