#!/usr/bin/env bash
# Provision the native PostgreSQL fixture on a standard macOS CI runner.
set -euo pipefail

SDKROOT=$(xcrun --show-sdk-path)
export SDKROOT
ssl_prefix=$(brew --prefix openssl@3)
export PATH="$ssl_prefix/bin:$PATH"
openssl version | grep -F 'OpenSSL 3.'

image="$RUNNER_TEMP/postgres-2.9.7-18.dmg"
mount=$(mktemp -d "$RUNNER_TEMP/postgresql.XXXXXXXX")
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --output "$image" 'https://github.com/PostgresApp/PostgresApp/releases/download/v2.9.7/Postgres-2.9.7-18.dmg'
printf '%s  %s\n' 'e00a4a45e322bb966253bab691c83fac06ec8eacf6833da27c98d4179f5052f6' "$image" \
  | shasum -a 256 -c
hdiutil attach "$image" -nobrowse -readonly -mountpoint "$mount"
trap 'hdiutil detach "$mount"' EXIT
for journey in --cli-journey --sql-files-cli; do
  python3 scripts/test-postgres-first-migration.py --native-bin "$mount/Postgres.app/Contents/Versions/18/bin" \
    --major 18 "$journey"
done
