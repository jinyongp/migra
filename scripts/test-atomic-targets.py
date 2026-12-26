"""Run the pinned product CLI against disposable SQLite files or an empty D1 DB."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import d1_stand_in


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    d1 = parser.add_mutually_exclusive_group()
    d1.add_argument("--d1", action="store_true", help="use a dedicated empty D1 test database")
    d1.add_argument("--d1-local", action="store_true",
                    help="use a local stand-in for D1; it does not prove the limits or permissions "
                         "of the real service")
    d1.add_argument("--d1-engine", action="store_true",
                    help="use workerd, which D1 runs on; run `npm ci` in scripts/d1-engine first")
    parser.add_argument("--d1-bulk", action="store_true",
                        help="on D1, also write the 10,000-row ledger and send the oversized guard "
                             "(uses 10,000+ rows of the daily write quota)")
    options = parser.parse_args()
    files = ("MIGRA_ATOMIC_D1_CONFIG", "MIGRA_ATOMIC_D1_TOKEN_FILE")
    ids = ("MIGRA_ATOMIC_D1_ACCOUNT_ID", "MIGRA_ATOMIC_D1_DATABASE_ID")
    local = options.d1_local or options.d1_engine
    if local:
        os.environ |= {ids[0]: "a" * 32, ids[1]: "11111111-2222-3333-4444-555555555555",
                       "MIGRA_ATOMIC_D1_TOKEN": "local"}
    if options.d1 and not all(os.environ.get(key) for key in ids):
        for key in files:
            if not os.environ.get(key) or not Path(os.environ[key]).is_file():
                parser.error(f"{key} must point to a fixture file, or set {' and '.join(ids)}")
    # Keep debug assertions for the fixture and fit the normal image hash budget.
    env = os.environ | {"CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0"}
    if options.d1_bulk:
        env["MIGRA_ATOMIC_D1_BULK"] = "1"
    if not (options.d1 or local):
        # Shadow file processing and the shared SQLite/D1 catalog and ledger SQL.
        subprocess.run(["cargo", "test", "--locked", "-p", "migra-adapter-sqlite"], check=True,
                       timeout=600, env=env)
    cargo = ["cargo", "build", "--locked", "-p", "migra-cli", "--features", "atomic-test-fixtures"]
    artifacts = subprocess.run([*cargo, "--bin", "migra", "--message-format=json"], check=True, text=True,
                                stdout=subprocess.PIPE, timeout=600, env=env).stdout
    executable = next(event["executable"] for event in map(json.loads, artifacts.splitlines())
                      if event.get("reason") == "compiler-artifact" and event.get("executable")
                      and event["target"]["name"] == "migra")
    test = ["cargo", "test", "--locked", "-p", "migra-cli", "--features", "atomic-test-fixtures", "--lib"]
    # The journeys below run at the same time and must not wait for each other's build.
    subprocess.run([*test, "--no-run"], check=True, timeout=600, env=env)
    test += ["apply_command::tests::atomic_journey::pinned_atomic_targets", "--", "--exact",
             "--ignored", "--nocapture"]
    with tempfile.TemporaryDirectory(prefix="migra-atomic-image-") as image_directory:
        # Cargo may replace its output while another feature set is built.
        # Every CLI process must use the same image as the verified release.
        # Migra refuses symbolic links in its roots, such as macOS /var.
        image = Path(image_directory).resolve() / Path(executable).name
        shutil.copyfile(executable, image)
        image.chmod(0o700)

        def journey(mode):
            with tempfile.TemporaryDirectory(prefix=f"migra-atomic-{mode}-") as temporary:
                directory = str(Path(temporary).resolve())
                if mode == "wal":
                    connection = sqlite3.connect(Path(directory) / "template.sqlite")
                    try:
                        assert connection.execute("PRAGMA journal_mode = WAL").fetchone() == ("wal",)
                    finally:
                        connection.close()
                extra = d1_files(Path(directory)) if mode == "d1" and all(
                    os.environ.get(key) for key in ids) else {}
                service = nullcontext()
                if options.d1_local:
                    service = d1_stand_in.serve(Path(image_directory) / "d1.sqlite", "a" * 32)
                elif options.d1_engine:
                    service = d1_stand_in.engine("a" * 32)
                with service as origin:
                    if origin:
                        extra["MIGRA_ATOMIC_D1_ORIGIN"] = origin
                    # One mode takes about a minute on a fast host. The limit
                    # leaves room for the slowest hosted runners and real D1.
                    try:
                        result = subprocess.run(
                            test, timeout=1200, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            env=env | extra | {
                                "MIGRA_ATOMIC_FIXTURE": directory,
                                "MIGRA_ATOMIC_BACKEND": mode,
                                "MIGRA_JOURNEY_CLI": str(image),
                            })
                    except subprocess.TimeoutExpired as expired:
                        return mode, "timed out", expired.stdout or b""
                    return mode, result.returncode, result.stdout

        modes = ("d1",) if options.d1 or local else ("delete", "wal")
        failed = []
        with ThreadPoolExecutor(len(modes)) as pool:
            for mode, outcome, output in pool.map(journey, modes):
                print(f"--- {mode}: {outcome or 'passed'}", flush=True)
                sys.stdout.buffer.write(output)
                sys.stdout.buffer.flush()
                if outcome:
                    failed.append(mode)
        if failed:
            sys.exit(f"Journeys failed: {', '.join(failed)}")


def d1_files(directory):
    """Write the D1 fixture files from IDs and a bearer token.

    The token comes from MIGRA_ATOMIC_D1_TOKEN, or else from the current
    Wrangler login, read just before the run and never printed.
    """
    token = os.environ.get("MIGRA_ATOMIC_D1_TOKEN")
    if not token:
        wrangler = [shutil.which("wrangler")] if shutil.which("wrangler") else ["npx", "-y", "wrangler@4"]
        output = subprocess.run([*wrangler, "auth", "token", "--json"], check=True, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120).stdout
        token = json.loads(output[output.index("{"):])["token"]
    secret = directory / "d1-credentials"
    secret.mkdir(mode=0o700)
    config = secret / "d1.json"
    token_file = secret / "d1.token"
    for path, text in ((config, json.dumps({"account_id": os.environ["MIGRA_ATOMIC_D1_ACCOUNT_ID"],
                                             "database_id": os.environ["MIGRA_ATOMIC_D1_DATABASE_ID"]})),
                       (token_file, token)):
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as handle:
            handle.write(text)
    return {"MIGRA_ATOMIC_D1_CONFIG": str(config), "MIGRA_ATOMIC_D1_TOKEN_FILE": str(token_file)}


if __name__ == "__main__":
    main()
