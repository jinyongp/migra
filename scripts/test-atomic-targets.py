"""Run the pinned product CLI against disposable SQLite files or an empty D1 DB."""

import argparse
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--d1", action="store_true", help="use a dedicated empty D1 test database")
    options = parser.parse_args()
    if options.d1:
        for key in ("MIGRA_ATOMIC_D1_CONFIG", "MIGRA_ATOMIC_D1_TOKEN_FILE"):
            if not os.environ.get(key) or not Path(os.environ[key]).is_file():
                parser.error(f"{key} must point to a fixture file")
    # Keep debug assertions for the fixture and fit the normal image hash budget.
    env = os.environ | {"CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0"}
    if not options.d1:
        # Shadow file processing and the shared SQLite/D1 catalog and ledger SQL.
        subprocess.run(["cargo", "test", "--locked", "-p", "migra-adapter-sqlite"], check=True,
                       timeout=600, env=env)
    cargo = ["cargo", "build", "--locked", "-p", "migra-cli", "--features", "atomic-test-fixtures"]
    artifacts = subprocess.run([*cargo, "--bin", "migra", "--message-format=json"], check=True, text=True,
                                stdout=subprocess.PIPE, timeout=600, env=env).stdout
    executable = next(event["executable"] for event in map(json.loads, artifacts.splitlines())
                      if event.get("reason") == "compiler-artifact" and event.get("executable")
                      and event["target"]["name"] == "migra")
    test = ["cargo", "test", "--locked", "-p", "migra-cli", "--features", "atomic-test-fixtures",
            "--lib", "apply_command::tests::atomic_journey::pinned_atomic_targets", "--", "--exact",
            "--ignored", "--nocapture"]
    with tempfile.TemporaryDirectory(prefix="migra-atomic-image-") as image_directory:
        # Cargo may replace its output while another feature set is built.
        # Every CLI process must use the same image as the verified release.
        # Migra refuses symbolic links in its roots, such as macOS /var.
        image = Path(image_directory).resolve() / Path(executable).name
        shutil.copyfile(executable, image)
        image.chmod(0o700)
        for mode in (("d1",) if options.d1 else ("delete", "wal")):
            with tempfile.TemporaryDirectory(prefix=f"migra-atomic-{mode}-") as temporary:
                directory = str(Path(temporary).resolve())
                if mode == "wal":
                    connection = sqlite3.connect(Path(directory) / "template.sqlite")
                    try:
                        assert connection.execute("PRAGMA journal_mode = WAL").fetchone() == ("wal",)
                    finally:
                        connection.close()
                subprocess.run(test, check=True, timeout=600, env=env | {
                    "MIGRA_ATOMIC_FIXTURE": directory,
                    "MIGRA_ATOMIC_BACKEND": mode,
                    "MIGRA_JOURNEY_CLI": str(image),
                })


if __name__ == "__main__":
    main()
