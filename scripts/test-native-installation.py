#!/usr/bin/env python3
"""Focused Linux installer journey with a disposable signing policy and home."""
import argparse
import json
from hashlib import sha256
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import tomllib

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


def packaging(home, bundle, installer_version, executable, profiles, source, check_product):
    files = home / "release"
    license_file = home / "fixture-license.txt"
    license_file.write_text("Disposable packaging fixture\n", encoding="utf-8")
    archive = home / "archive.tar"
    inventory = home / "inventory.json"
    package = [sys.executable, REPO / "scripts/release-assets.py"]
    target = "x86_64-unknown-linux-gnu"
    subprocess.run([
        *package, "archive", "--target", target, "--executable", executable,
        "--schema", profiles, "--license", license_file, "--output", archive, "--inventory", inventory,
    ], check=True)
    with tarfile.open(archive, mode="r:") as payload:
        members = payload.getmembers()
        assert [(member.name, member.mode, member.mtime) for member in members] == [
            ("LICENSE", 0o600, 0), ("migra", 0o700, 0), ("schema.json", 0o600, 0),
        ]
        assert all(member.isfile() for member in members)
    manifest_ref = json.loads(inventory.read_bytes())["archive"]
    assert int(manifest_ref["byte_length"]) == archive.stat().st_size

    projected = home / "Cargo.toml"
    projected.write_bytes((REPO / "Cargo.toml").read_bytes())
    runpy.run_path(REPO / "scripts/release-build.py")["workspace_version"](projected, "0.42.0-rc.1")
    workspace = tomllib.loads(projected.read_text(encoding="utf-8"))
    assert workspace["workspace"]["package"]["version"] == "0.42.0-rc.1"

    signed = json.loads((bundle / "bundle.json").read_bytes())["release_manifest"]
    manifest_input = home / "release-input.json"
    manifest_input.write_text(json.dumps(signed), encoding="utf-8")
    native_assets = home / "manifest-assets"
    native_assets.mkdir()
    for index, role in enumerate(("archive", "installer", "sbom")):
        filename = signed["platforms"][0][role]["filename"]
        (native_assets / filename).write_bytes((bundle / f"asset-{index}").read_bytes())
    canonical = home / "release.json"
    subprocess.run([
        *package, "manifest", "--version", installer_version, "--commit", source,
        "--inputs", manifest_input, "--assets", native_assets, "--output", canonical,
    ], check=True)
    reference = json.loads((bundle / "bundle.json").read_bytes())["release_evidence"]["manifest_ref"]
    actual = sha256(b"migra/release/1/jcs-rfc8785-v1\0" + canonical.read_bytes()).hexdigest()
    assert reference["digest"] == f"sha256:{actual}"
    aliases = home / "release-set.json"
    promotion = [*package, "site-policy", "--retain", "1.2.3", "--retain", "2.0.0-rc.0", "--output", aliases]
    subprocess.run([*promotion, "--alias", "1.2.3"], check=True)
    assert json.loads(aliases.read_bytes())["aliases"]["tag"] == "v1.2.3"
    assert subprocess.run([*promotion, "--alias", "2.0.0-rc.0"], capture_output=True).returncode == 2

    trust = home / ".migra/release-trust"
    policy = trust / installer_version / "policy.json"
    verification = [*package, "verify", "--version", installer_version, "--bundle", bundle / "bundle.json", "--trust", trust]
    if check_product:
        verification.append("--check-product")
    denied = subprocess.run([*verification, "--approved-policy", "0" * 64], capture_output=True)
    assert denied.returncode == 2 and b"independently approved bytes" in denied.stderr
    subprocess.run([*verification, "--approved-policy", sha256(policy.read_bytes()).hexdigest()], check=True)

    bootstrap = [
        *package, "bootstrap", "--version", installer_version, "--commit", source,
        "--repository", "example/migra", "--bundle", bundle / "bundle.json",
        "--trust-policy", policy, "--approved-policy", sha256(policy.read_bytes()).hexdigest(),
    ]
    if "-" in installer_version:
        subprocess.run([*bootstrap, "--publication", "--out", files], check=True)
    else:
        rejected = subprocess.run([*bootstrap, "--publication", "--out", files], capture_output=True)
        assert rejected.returncode == 2 and b"platform set" in rejected.stderr
        assert not files.exists()
        subprocess.run([*bootstrap, "--out", files], check=True)
    assert json.loads((files / "distribution.json").read_bytes())["targets"] == [target]
    subprocess.run(["sha256sum", "--check", "SHA256SUMS"], cwd=files, check=True, capture_output=True)
    shell = files / "install.sh"
    subprocess.run(["sh", "-n", shell], check=True)
    fresh = home / "fresh"
    fresh.mkdir(mode=0o700)
    tools = home / "fixture-tools"
    tools.mkdir()
    curl = tools / "curl"
    curl.write_text("""#!/bin/sh
set -eu
while [ "$#" -gt 3 ]; do shift; done
[ "$1" = --output ] || exit 2
case "$3" in
  https://github.com/example/migra/releases/download/"$FIXTURE_TAG"/*)
    cp -- "$FIXTURE_ASSETS/${3##*/}" "$2" ;;
  *) exit 2 ;;
esac
""", encoding="utf-8")
    curl.chmod(0o700)
    env = {**os.environ, "HOME": str(fresh), "PATH": f"{tools}:{os.environ['PATH']}",
           "FIXTURE_ASSETS": str(files), "FIXTURE_TAG": f"v{installer_version}"}
    installed = subprocess.run(["sh"], input=shell.read_bytes(), env=env, capture_output=True)
    assert installed.returncode == 0, (installed.stdout, installed.stderr)
    assert b"Installed" in installed.stdout and b"Selected" in installed.stdout
    entry = fresh / ".local/bin/migra"
    assert entry.resolve(strict=True).read_bytes() == executable.read_bytes()
    if shutil.which("pwsh"):
        powershell_home = home / "powershell-home"
        powershell_home.mkdir(mode=0o700)
        powershell = subprocess.run([
            "pwsh", "-NoProfile", "-NonInteractive", "-Command",
            "Get-Content -Raw -LiteralPath $env:INSTALLER_SCRIPT | Invoke-Expression",
        ], env={**env, "HOME": str(powershell_home), "INSTALLER_SCRIPT": str(files / "install.ps1")},
           capture_output=True, timeout=180)
        assert powershell.returncode == 0, (powershell.stdout, powershell.stderr)
        assert (powershell_home / ".local/bin/migra").read_bytes() == executable.read_bytes()
        print("PowerShell in-memory bootstrap passed on the Linux installer fixture.")
    trust_asset = files / f"{target}-bootstrap-trust.json"
    retained = fresh / ".migra/release-trust" / installer_version / "bootstrap-trust.json"
    original = trust_asset.read_bytes()
    assert retained.read_bytes() == original and retained.stat().st_mode & 0o777 == 0o600
    installer = home / "migra-install"
    assert check(installer, fresh, ["install", "--version", installer_version])["data"]["replayed"]
    staged_trust = bundle / "bootstrap-trust.json"
    staged_trust.write_bytes(original)
    empty = home / "empty"
    empty.mkdir(mode=0o700)
    command = ["install", "--bundle", bundle / "bundle.json", "--bootstrap-trust-sha256"]
    denied = check(installer, empty, [*command, "sha256:" + "0" * 64], 3)
    assert denied["diagnostics"][0]["code"] == "migra.release.trust_denied"
    assert not (empty / ".migra").exists() and not (empty / ".local").exists()
    alternate = json.loads(original)
    alternate["policy"] += "\n"
    changed = json.dumps(alternate).encode()
    staged_trust.write_bytes(changed)
    denied = check(installer, fresh, [*command, "sha256:" + sha256(changed).hexdigest()], 3)
    assert denied["diagnostics"][0]["code"] == "migra.release.trust_denied"
    assert retained.read_bytes() == original
    staged_trust.unlink()

    run = ["sh", shell, "--assets-dir", files]
    assert subprocess.run([*run, "--version", "9.9.9"], capture_output=True).returncode == 2
    installed = subprocess.run([*run, "--activate"], env={**os.environ, "HOME": str(home)}, capture_output=True)
    assert installed.returncode == 0, (installed.stdout, installed.stderr)
    assert b"Installed" in installed.stdout and b"Selected" in installed.stdout
    assert installed.stderr == b""
    checksum = files / signed["platforms"][0]["installer"]["filename"]
    payload = checksum.read_bytes()
    checksum.write_bytes(bytes([payload[0] ^ 1]) + payload[1:])
    rejected = subprocess.run(run, env={**os.environ, "HOME": str(home)}, capture_output=True)
    assert rejected.returncode == 2 and b"digest check" in rejected.stderr and not rejected.stdout
    print("Deterministic USTAR, exact release binding, approved installer and offline POSIX bootstrap checks passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packaging", action="store_true")
    parser.add_argument("--built-directory", type=Path)
    parser.add_argument("--version")
    parser.add_argument("--source")
    args = parser.parse_args()
    if any((args.built_directory, args.version, args.source)) and not all((args.built_directory, args.version, args.source)):
        parser.error("--built-directory, --version and --source must be provided together")
    if args.built_directory is None:
        subprocess.run(["cargo", "build", "--locked", "-p", "migra-installer", "--features", "bundled-sqlite"], check=True)
        target = Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target")) / "debug"
    else:
        target = args.built_directory.resolve(strict=True)
    source = args.source or "a" * 40
    with TemporaryDirectory(prefix="migra-install-fixture-") as directory:
        home = Path(directory)
        installer = home / "migra-install"
        shutil.copyfile(target / "migra-install", installer)
        installer.chmod(0o700)
        version = subprocess.check_output([installer, "--version"], text=True).strip().split()[-1]
        if args.version:
            assert version == args.version
        state = home / ".migra"
        bundle = home / "offline bundle"
        parsed = check(installer, home, ["install", "--version", "latest"], 2)
        assert parsed["effect_status"] == "none" and not state.exists(), parsed
        executable = home / "fixture-migra"
        if args.built_directory:
            shutil.copyfile(target / "migra", executable)
        else:
            executable.write_bytes(b"#!/bin/sh\nprintf 'fixture migration binary\n'\n")
        profiles = home / "profiles.json"
        original = json.loads((REPO / "crates/migra-release/fixtures/offline-release.json").read_bytes())
        profiles.write_text(json.dumps(original["manifest"]["profiles"]), encoding="utf-8")
        subprocess.run([
            "uv", "run", "--script", REPO / "scripts/fixtures/sign-cli-release.py", executable, profiles,
            "--version", version, "--installer", installer, "--bundle-dir", bundle, "--state-dir", state,
            "--repository", "https://github.com/example/migra", "--source", source,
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
            json.loads(path.read_bytes()) for path in (state / "objects").glob("object-*/marker.json")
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
        if args.built_directory:
            product = check(entry, home, ["version"])["data"]
            assert product["version"] in {version, f"{version}+local"}
            assert product["source_commit"] == source
        else:
            assert subprocess.check_output([entry]) == b"fixture migration binary\n"
        assert check(installer, home, [*install, "--activate"])["data"]["activation_status"] == "already_selected"
        stale = check(installer, home, ["activate", "--installation", first["installation_id"], "--if-revision", "stale"], 4)
        assert stale["data"]["activation_status"] == "rejected" and entry.readlink() == binary, stale
        current = check(installer, home, ["list"])["data"]["selection"]
        assert current["revision"] == selected["selection_revision"]

        if args.packaging:
            packaging(home, bundle, version, executable, profiles, source, args.built_directory is not None)

        binary.write_bytes(b"changed")
        integrity = check(installer, home, ["install", "--version", version], 3)
        assert integrity["diagnostics"][0]["code"] == "migra.release.archive_invalid", integrity
    print("Signed offline install, cache replay, list, activation CAS, foreign entry and tamper checks passed.")


if __name__ == "__main__":
    main()
