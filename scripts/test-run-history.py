#!/usr/bin/env python3
"""Read one retained migration run through the actual CLI in new processes."""

import json
import os
import subprocess


def main():
    package = ["-p", "migra-cli", "--features", "bundled-sqlite", "--locked"]
    built = subprocess.run(
        ["cargo", "build", *package, "--bin", "migra", "--message-format=json"],
        check=True, stdout=subprocess.PIPE, text=True, timeout=480,
    )
    binaries = [
        event["executable"]
        for line in built.stdout.splitlines()
        if (event := json.loads(line)).get("reason") == "compiler-artifact"
        and event.get("executable")
        and event.get("target", {}).get("kind") == ["bin"]
        and event["target"]["name"] == "migra"
    ]
    if len(binaries) != 1:
        raise RuntimeError("expected the executable for the migra fixture")
    subprocess.run(
        [
            "cargo", "test", *package, "--lib",
            "plan_publication::tests::fresh_process_restores_original_run_and_request",
            "--", "--ignored", "--exact",
        ],
        env=os.environ | {"MIGRA_HISTORY_FIXTURE_CLI": binaries[0]},
        check=True, timeout=120,
    )


if __name__ == "__main__":
    main()
