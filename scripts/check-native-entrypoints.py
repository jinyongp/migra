"""Exercise binaries built for the runner, including their machine output."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def invoke(binary, *arguments):
    result = subprocess.run([binary, *arguments], capture_output=True, timeout=30)
    assert result.returncode == 0, (arguments, result.returncode, result.stdout, result.stderr)
    return result.stdout


def check_rejection(binary, command_name):
    for color in ("never", "always"):
        result = subprocess.run([binary, "no-such-command", "--color", color], capture_output=True, timeout=30)
        assert result.returncode == 2, result
        assert not result.stdout, result
        assert (b"\x1b[1;31m" in result.stderr) == (color == "always"), result
        assert f"{command_name} --help".encode() in result.stderr, result
    structured = subprocess.run(
        [binary, "no-such-command", "--output", "json", "--color", "always"],
        capture_output=True, timeout=30,
    )
    assert structured.returncode == 2 and not structured.stderr, structured
    assert b"\x1b" not in structured.stdout and len(structured.stdout.splitlines()) == 1, structured
    result = json.loads(structured.stdout)
    assert result["outcome"] == "rejected" and result["effect_status"] == "none", result


def main():
    target, = sys.argv[1:]
    directory = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug"
    suffix = ".exe" if os.name == "nt" else ""
    migra = directory / f"migra{suffix}"
    installer = directory / f"migra-install{suffix}"
    assert b"migra" in invoke(migra, "--help")
    result = json.loads(invoke(migra, "version", "--output", "json"))
    assert result["outcome"] == "succeeded", result
    identity = result["data"]
    assert identity["target"] == target, identity
    assert identity["source_commit"] == os.environ["GITHUB_SHA"], identity
    assert identity["executable_digest"] == "sha256:" + hashlib.sha256(migra.read_bytes()).hexdigest(), identity
    assert b"migra-install" in invoke(installer, "--help")
    assert invoke(installer, "--version").startswith(b"migra-install ")
    check_rejection(migra, "migra")
    check_rejection(installer, "migra-install")
    config = (Path(__file__).resolve().parent.parent / "crates/migra-authoring/fixtures/project.toml").resolve()
    document = json.loads(invoke(migra, "document", "check", "--source-file", config, "--output", "json"))
    assert document["data"]["kind"] == "migra.project", document
    assert document["data"]["gate"]["checked_layers"] == ["toml.syntax", "document.schema", "document.normalization"], document


if __name__ == "__main__":
    main()
