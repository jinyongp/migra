"""Exercise binaries built for the runner, including their machine output."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def invoke(binary, *arguments):
    return subprocess.run([binary, *arguments], check=True, capture_output=True, timeout=30).stdout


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
    with TemporaryDirectory(prefix="migra-native-document-") as scratch:
        config = Path(scratch) / "migra.toml"
        config.write_text('kind = "migra.project"\nproject_id = "native-smoke"\nstore_ref = "local"\n', encoding="utf-8")
        document = json.loads(invoke(migra, "document", "check", "--source-file", config, "--output", "json"))
        assert document["data"]["kind"] == "migra.project", document
        assert document["data"]["gate"]["checked_layers"] == ["toml.syntax", "document.schema", "document.normalization"], document


if __name__ == "__main__":
    main()
