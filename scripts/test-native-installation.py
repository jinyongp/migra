#!/usr/bin/env python3
"""Focused Linux installer journey with a disposable signing policy and home."""
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

REPO = Path(__file__).resolve().parents[1]


def check(binary, home, arguments, status=0):
    result = subprocess.run(
        [binary, *arguments, "--no-input", "--api-version", "1", "--output", "json"],
        env={**os.environ, "HOME": str(home)}, capture_output=True, check=False,
    )
    assert result.returncode == status, (arguments, result.returncode, result.stdout, result.stderr)
    assert result.stderr == b"", (arguments, result.stderr)
    assert len(result.stdout.splitlines()) == 1, result.stdout
    return json.loads(result.stdout)


def main():
    subprocess.run(["cargo", "build", "--locked", "-p", "migra-installer", "--features", "bundled-sqlite"], check=True)
    target = Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target"))
    installer = target / "debug/migra-install"
    version = subprocess.check_output([installer, "--version"], text=True).strip().split()[-1]
    with TemporaryDirectory(prefix="migra-install-fixture-") as directory:
        home = Path(directory)
        state = home / ".migra"
        bundle = home / "offline bundle"
        parsed = check(installer, home, ["install", "--version", "latest"], 2)
        assert parsed["effect_status"] == "none" and not state.exists(), parsed
        executable = home / "fixture-migra"
        executable.write_bytes(b"#!/bin/sh\nprintf 'fixture migration binary\n'\n")
        profiles = home / "profiles.json"
        original = json.loads((REPO / "crates/migra-release/fixtures/offline-release.json").read_bytes())
        profiles.write_text(json.dumps(original["manifest"]["profiles"]), encoding="utf-8")
        subprocess.run([
            "uv", "run", "--script", REPO / "scripts/fixtures/sign-cli-release.py", executable, profiles,
            "--version", version, "--installer", installer, "--bundle-dir", bundle, "--state-dir", state,
        ], check=True)

        install = ["install", "--bundle", bundle / "bundle.json"]
        first = check(installer, home, install)["data"]
        assert first["installation_status"] == "installed" and first["activation_status"] == "not_requested", first
        binary = Path(first["executable_path"])
        assert binary.read_bytes() == executable.read_bytes()
        assert binary.stat().st_mode & 0o777 == 0o700
        assert not (home / ".local/bin/migra").exists()
        assert (state / "release-cache" / version / "bundle.json").is_file()

        listed = check(installer, home, ["list"])["data"]
        assert listed["selection"] is None
        assert [item["installation_id"] for item in listed["installations"]] == [first["installation_id"]]
        assert listed["retention"][0]["gc_state"] == "pinned", listed
        marker = next(
            json.loads(path.read_bytes()) for path in state.glob("object-*/marker.json")
            if json.loads(path.read_bytes())["subject"].get("artifact") == first["staging_evidence"][0]
        )
        assert marker["materialization_generation"] and marker["content"]["byte_length"] != "0"
        replay = check(installer, home, ["install", "--version", version])["data"]
        assert replay["replayed"] and replay["installation_id"] == first["installation_id"]

        bindir = home / ".local/bin"
        bindir.mkdir(mode=0o700)
        entry = bindir / "migra"
        entry.write_text("unmanaged entry", encoding="utf-8")
        conflict = check(installer, home, [*install, "--activate"], 4)
        assert conflict["effect_status"] == "partial" and conflict["data"]["activation_status"] == "rejected", conflict
        assert entry.read_text(encoding="utf-8") == "unmanaged entry"
        entry.unlink()
        entry.symlink_to(binary)
        conflict = check(installer, home, [*install, "--activate"], 4)
        assert conflict["data"]["activation_status"] == "rejected" and entry.readlink() == binary
        entry.unlink()
        selected = check(installer, home, [*install, "--activate"])["data"]
        assert selected["activation_status"] == "activated" and entry.readlink() == binary, selected
        assert subprocess.check_output([entry]) == b"fixture migration binary\n"
        assert check(installer, home, [*install, "--activate"])["data"]["activation_status"] == "already_selected"
        stale = check(installer, home, ["activate", "--installation", first["installation_id"], "--if-revision", "stale"], 4)
        assert stale["data"]["activation_status"] == "rejected" and entry.readlink() == binary, stale
        current = check(installer, home, ["list"])["data"]["selection"]
        assert current["revision"] == selected["selection_revision"]

        binary.write_bytes(b"changed")
        integrity = check(installer, home, ["install", "--version", version], 3)
        assert integrity["diagnostics"][0]["code"] == "migra.release.archive_invalid", integrity
    print("Signed offline install, cache replay, list, activation CAS, foreign entry and tamper checks passed.")


if __name__ == "__main__":
    main()
