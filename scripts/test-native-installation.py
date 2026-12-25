#!/usr/bin/env python3
"""Focused native Unix installer journey with a pinned SHA-256 bundle and disposable home."""
import argparse
import json
from hashlib import file_digest, sha256
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import platform
import tarfile
from tempfile import TemporaryDirectory
import tomllib

REPO = Path(__file__).resolve().parents[1]


def check(binary, home, arguments, status=0, *, cwd=None):
    env = {**os.environ, "HOME": str(home)}
    if os.name == "nt":
        env["USERPROFILE"] = str(home)
    result = subprocess.run(
        [binary, *arguments, "--no-input", "--api-version", "1", "--output", "json"],
        cwd=cwd, env=env, capture_output=True, check=False,
    )
    assert result.returncode == status, (arguments, result.returncode, result.stdout, result.stderr)
    assert result.stderr == b"", (arguments, result.stderr)
    assert len(result.stdout.splitlines()) == 1, result.stdout
    return json.loads(result.stdout)


def check_release_pin(binary, home, version):
    project = home / "release-pin-project"
    project.mkdir(mode=0o700)
    check(binary, home, ["init", "--project-id", "release-pin"], cwd=project)
    lock = check(binary, home, ["lock", "check", "--cli"], 5, cwd=project)["data"]
    check(binary, home, [
        "lock", "update", "--cli", version, "--if-revision", lock["lock_revision"],
    ], cwd=project)
    confirmed = check(binary, home, ["lock", "check", "--cli"], cwd=project)["data"]
    assert confirmed["actual_cli"]["version"] == version, confirmed
    adapters = check(binary, home, ["adapter", "list"], cwd=project)["data"]["items"]
    installed = {item["id"] for item in adapters if item["installed"] and item["locked"]}
    assert {"migra.sqlite", "migra.d1"} <= installed, adapters


def packaging(home, files, version, executable, target):
    with tarfile.open(files / f"migra-{target}.tar", mode="r") as payload:
        members = payload.getmembers()
        assert [(member.name, member.mode, member.mtime) for member in members] == [
            ("LICENSE", 0o600, 0), ("completion.sh", 0o600, 0),
            ("migra", 0o700, 0), ("schema.json", 0o600, 0),
        ]
        assert all(member.isfile() for member in members)

    projected = home / "Cargo.toml"
    projected.write_bytes((REPO / "Cargo.toml").read_bytes())
    runpy.run_path(REPO / "scripts/release-build.py")["workspace_version"](projected, "0.42.0-rc.1")
    workspace = tomllib.loads(projected.read_text(encoding="utf-8"))
    assert workspace["workspace"]["package"]["version"] == "0.42.0-rc.1"

    assert json.loads((files / "distribution.json").read_bytes())["targets"] == [target]
    for line in (files / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        expected, filename = line.split("  ", 1)
        with (files / filename).open("rb") as asset:
            assert file_digest(asset, "sha256").hexdigest() == expected, filename
    shell = files / "install.sh"
    subprocess.run(["sh", "-n", shell], check=True)
    fresh = home / "fresh"
    fresh.mkdir(mode=0o700)
    physical_staging = home / "staging"
    physical_staging.mkdir(mode=0o700)
    staging_alias = home / "staging-link"
    staging_alias.symlink_to(physical_staging, target_is_directory=True)
    tools = home / "fixture-tools"
    tools.mkdir()
    curl = tools / "curl"
    curl.write_text("""#!/bin/sh
set -eu
if [ -n "${FIXTURE_CURL_EXIT:-}" ]; then
  case " $* " in *" --show-error "*|*" --progress-bar "*|*" --silent "*) ;; *) exit 2 ;; esac
  case " $* " in *" --show-error "*|*" --progress-bar "*) echo "curl: raw tool text" >&2 ;; esac
  exit "$FIXTURE_CURL_EXIT"
fi
while [ "$#" -gt 3 ]; do shift; done
[ "$1" = --output ] || exit 2
case "$3" in
  https://github.com/example/migra/releases/download/"$FIXTURE_TAG"/*)
    cp -- "$FIXTURE_ASSETS/${3##*/}" "$2" ;;
  *) exit 2 ;;
esac
""", encoding="utf-8")
    curl.chmod(0o700)
    env = {**os.environ, "HOME": str(fresh), "PATH": f"{tools}:{os.environ['PATH']}", "TMPDIR": str(staging_alias),
           "FIXTURE_ASSETS": str(files), "FIXTURE_TAG": f"v{version}"}
    installed = subprocess.run(["sh"], input=shell.read_bytes(), env=env, capture_output=True)
    assert installed.returncode == 0, (installed.stdout, installed.stderr)
    assert b"Installed" in installed.stdout and b"Selected" in installed.stdout
    progress = [b"  Downloading release files", b"  SHA-256 verified", b"  Installing and selecting the default version"]
    assert installed.stderr.splitlines()[1:4] == progress, installed.stderr
    assert all(line not in installed.stdout for line in progress), installed.stdout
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
        assert powershell.stderr.splitlines()[1:4] == progress, powershell.stderr
        assert all(line not in powershell.stdout for line in progress), powershell.stdout
        print("PowerShell in-memory bootstrap passed on the native Unix installer fixture.")

    # A failed download is reported in the script's own words, never in those of
    # curl or the shell. Code 0 stands for a download that left no file.
    foreign = (b"raw tool text", b"No such file", b"Cannot find path")
    refused_home = home / "download-refused"
    refused_home.mkdir(mode=0o700)
    commands = [["sh", shell]]
    if shutil.which("pwsh"):
        commands.append(["pwsh", "-NoProfile", "-NonInteractive", "-File", files / "install.ps1"])
    for command in commands:
        for code, text in ((6, b"Could not connect to GitHub"), (22, b"GitHub did not provide"),
                           (28, b"took too long"), (60, b"secure connection"), (18, b"did not complete"),
                           (0, b"")):
            refused = subprocess.run(
                command, env={**env, "HOME": str(refused_home), "NO_COLOR": "1", "FIXTURE_CURL_EXIT": str(code)},
                capture_output=True, timeout=180)
            assert refused.returncode != 0 and not refused.stdout, (code, refused.stdout, refused.stderr)
            # PowerShell wraps a long message and starts each line with a bar.
            said = b" ".join(refused.stderr.replace(b"|", b" ").split())
            assert text in said and not any(raw in said for raw in foreign), (code, refused.stderr)
            assert not (refused_home / ".migra").exists()

    checksum = files / f"migra-install-{target}"
    payload = checksum.read_bytes()
    checksum.write_bytes(bytes([payload[0] ^ 1]) + payload[1:])
    empty = home / "bootstrap-tamper"
    empty.mkdir(mode=0o700)
    rejected = subprocess.run(
        ["sh", shell, "--assets-dir", files], env={**os.environ, "HOME": str(empty)},
        capture_output=True,
    )
    assert rejected.returncode == 2 and b"digest check" in rejected.stderr and not rejected.stdout
    assert b"SHA-256 verified" not in rejected.stderr, rejected.stderr
    assert not (empty / ".migra").exists()
    checksum.write_bytes(payload)
    print("Deterministic USTAR, exact release binding and SHA-256 POSIX bootstrap checks passed.")


def windows_installation(args):
    if args.built_directory is None:
        subprocess.run([
            "cargo", "build", "--locked", "-p", "migra-cli", "-p", "migra-installer",
            "--features", "migra-cli/bundled-sqlite,migra-installer/bundled-sqlite",
        ], check=True)
        built = Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target")) / "debug"
    else:
        built = args.built_directory.resolve(strict=True)
    executable = built / "migra.exe"
    installer = built / "migra-install.exe"
    selector = built / "migra-selector.exe"
    product = json.loads(subprocess.check_output([executable, "version", "--output", "json"]))["data"]
    version = args.version or subprocess.check_output([installer, "--version"], text=True).strip().split()[-1]
    source = args.source or product["source_commit"]
    target = product["target"]
    assert target in {"x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc"}, product
    shells = [path for name in ("pwsh", "powershell.exe") if (path := shutil.which(name))]
    assert shells, "PowerShell is required on the native Windows runner"

    with TemporaryDirectory(prefix="migra-install-windows-") as temp:
        root = Path(temp).resolve()
        assets = root / "release"
        license_file = root / "fixture-license.txt"
        license_file.write_text("Disposable packaging fixture\n", encoding="utf-8")
        subprocess.run([
            sys.executable, REPO / "scripts/release-assets.py", "prepare",
            "--version", version, "--commit", source, "--repository", "example/migra",
            "--source-epoch", "0", "--build", f"{target}={built}", "--out", assets,
            "--license", license_file, "--check-product",
        ], check=True)
        with tarfile.open(assets / f"migra-{target}.tar") as payload:
            member = payload.getmember("migra-selector.exe")
            with payload.extractfile(member) as body:
                assert body.read() == selector.read_bytes()
        script = assets / "install.ps1"
        descriptor = assets / f"{target}-bundle.json"
        manual_home = root / "native-installer"
        manual_home.mkdir()
        try:
            installed = check(installer, manual_home, [
                "install", "--bundle", descriptor,
                "--bundle-sha256", "sha256:" + sha256(descriptor.read_bytes()).hexdigest(),
            ])["data"]
        except AssertionError:
            state = manual_home / ".migra"
            if state.is_dir():
                print("Installer runtime fixture entries:", sorted(path.name for path in state.iterdir()), flush=True)
            raise
        assert installed["installation_status"] == "installed"
        assert installed["activation_status"] == "not_requested"
        assert Path(installed["executable_path"]).read_bytes() == executable.read_bytes()
        check_release_pin(Path(installed["executable_path"]), manual_home, version)

        def bootstrap(shell, home):
            home.mkdir()
            return subprocess.run([
                shell, "-NoProfile", "-NonInteractive", "-Command",
                "$install = [ScriptBlock]::Create((Get-Content -Raw -LiteralPath $env:INSTALL_FIXTURE_SCRIPT)); "
                "& $install -AssetsDir $env:INSTALL_FIXTURE_ASSETS -Activate",
            ], env={**os.environ, "HOME": str(home), "USERPROFILE": str(home),
                    "INSTALL_FIXTURE_SCRIPT": str(script), "INSTALL_FIXTURE_ASSETS": str(assets)},
                capture_output=True, timeout=180)

        for index, shell in enumerate(shells):
            home = root / f"shell-{index}"
            installed = bootstrap(shell, home)
            assert installed.returncode == 0, (installed.stdout, installed.stderr)
            assert b"Installed Migra" in installed.stdout
            progress = [b"Reading local release files", b"SHA-256 verified", b"Installing and selecting the default version"]
            lines = installed.stderr.splitlines()
            assert [line.strip() for line in lines[1:4]] == progress, installed.stderr
            assert all(line not in installed.stdout for line in progress), installed.stdout
            entry = home / ".local/bin/migra.exe"
            assert entry.read_bytes() == selector.read_bytes()
            data = check(entry, home, ["version"])["data"]
            assert data["target"] == target and data["source_commit"] == source, data
            listed = check(installer, home, ["list"])["data"]
            selected = listed["selection"]
            original = listed["installations"][0]
            assert selected["installation_id"] == original["installation_id"], listed
            assert Path(original["executable_path"]).read_bytes() == executable.read_bytes()
            replay = check(installer, home, ["install", "--version", version])["data"]
            assert replay["replayed"] and replay["installation_id"] == original["installation_id"]
            conflict = check(installer, home, [
                "activate", "--installation", original["installation_id"], "--if-revision", "stale",
            ], 4)
            assert conflict["data"]["activation_status"] == "rejected"
            assert entry.read_bytes() == selector.read_bytes()

        tampered = assets / f"migra-install-{target}"
        data = tampered.read_bytes()
        tampered.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        home = root / "tampered"
        refused = bootstrap(shells[0], home)
        assert refused.returncode != 0 and not refused.stdout, (refused.stdout, refused.stderr)
        assert b"digest check" in refused.stderr and b"SHA-256 verified" not in refused.stderr
        assert not (home / ".migra").exists()
    print("Windows PowerShell bootstrap, native selector, replay, activation CAS and checksum rejection passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packaging", action="store_true")
    parser.add_argument("--built-directory", type=Path)
    parser.add_argument("--version")
    parser.add_argument("--source")
    args = parser.parse_args()
    if any((args.built_directory, args.version, args.source)) and not all((args.built_directory, args.version, args.source)):
        parser.error("--built-directory, --version and --source must be provided together")
    if os.name == "nt":
        return windows_installation(args)
    if args.built_directory is None:
        subprocess.run(["cargo", "build", "--locked", "-p", "migra-installer", "--features", "bundled-sqlite"], check=True)
        built = Path(os.environ.get("CARGO_TARGET_DIR", REPO / "target")) / "debug"
    else:
        built = args.built_directory.resolve(strict=True)
    source = args.source or "a" * 40
    architecture = "aarch64" if platform.machine() == "arm64" else platform.machine()
    target = f"{architecture}-{'apple-darwin' if sys.platform == 'darwin' else 'unknown-linux-gnu'}"
    with TemporaryDirectory(prefix="migra-install-fixture-") as directory:
        home = Path(directory).resolve()
        staged = home / "built"
        staged.mkdir()
        installer = staged / "migra-install"
        shutil.copy2(built / "migra-install", installer)
        version = subprocess.check_output([installer, "--version"], text=True).strip().split()[-1]
        if args.version:
            assert version == args.version
        state = home / ".migra"
        files = home / "release"
        parsed = check(installer, home, ["install", "--version", "latest"], 2)
        assert parsed["effect_status"] == "none" and not state.exists(), parsed
        executable = staged / "migra"
        if args.built_directory:
            shutil.copy2(built / "migra", executable)
        else:
            executable.write_bytes(b"#!/bin/sh\nprintf 'fixture migration binary\n'\n")
            (staged / "completion.sh").write_text("# Bash completion fixture\n", encoding="utf-8")
        license_file = home / "fixture-license.txt"
        license_file.write_text("Disposable packaging fixture\n", encoding="utf-8")
        prepare = [
            sys.executable, REPO / "scripts/release-assets.py", "prepare",
            "--version", version, "--commit", source, "--repository", "example/migra",
            "--source-epoch", "0", "--build", f"{target}={staged}", "--out", files,
            "--license", license_file,
        ]
        if args.built_directory:
            prepare.append("--check-product")
        subprocess.run(prepare, check=True)

        descriptor = files / f"{target}-bundle.json"
        original = descriptor.read_bytes()
        pin = "sha256:" + sha256(original).hexdigest()
        manual = ["install", "--bundle", descriptor]
        for command, status in (
            (manual, 2), ([*manual, "--bundle-sha256", "wrong"], 2),
            ([*manual, "--bundle-sha256", "sha256:" + "0" * 64], 3),
        ):
            denied = check(installer, home, command, status)
            assert denied["effect_status"] == "none" and not state.exists(), denied
            if status == 3:
                assert denied["diagnostics"][0]["code"] == "migra.release.bundle_invalid", denied
        install = [*manual, "--bundle-sha256", pin]
        archive = files / f"migra-{target}.tar"
        archive.rename(home / "temporarily-missing")
        unavailable = check(installer, home, install, 8)
        assert unavailable["effect_status"] == "none" and not state.exists(), unavailable
        (home / "temporarily-missing").rename(archive)
        payload = archive.read_bytes()
        archive.write_bytes(bytes([payload[0] ^ 1]) + payload[1:])
        denied = check(installer, home, install, 3)
        assert denied["effect_status"] == "none" and not state.exists(), denied
        archive.write_bytes(payload)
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
            check_release_pin(entry, home, version)
        else:
            assert subprocess.check_output([entry]) == b"fixture migration binary\n"
        assert check(installer, home, [*install, "--activate"])["data"]["activation_status"] == "already_selected"
        stale = check(installer, home, ["activate", "--installation", first["installation_id"], "--if-revision", "stale"], 4)
        assert stale["data"]["activation_status"] == "rejected" and entry.readlink() == binary, stale
        current = check(installer, home, ["list"])["data"]["selection"]
        assert current["revision"] == selected["selection_revision"]


        pin_file = state / "release-pins" / version / "bundle.sha256"
        assert pin_file.read_text(encoding="ascii") == pin and pin_file.stat().st_mode & 0o777 == 0o600
        pin_file.chmod(0o644)
        denied = check(installer, home, ["install", "--version", version], 3)
        assert denied["effect_status"] == "none"
        pin_file.chmod(0o600)
        retained = state / "release-cache" / version / "bundle.json"
        assert retained.read_bytes() == original
        assert check(installer, home, manual)["data"]["replayed"]

        descriptor.write_bytes(original + b"\n")
        altered = "sha256:" + sha256(descriptor.read_bytes()).hexdigest()
        conflict = check(installer, home, [*manual, "--bundle-sha256", altered], 4)
        assert conflict["diagnostics"][0]["code"] == "migra.release.bundle_conflict", conflict
        assert pin_file.read_text(encoding="ascii") == pin and retained.read_bytes() == original
        descriptor.write_bytes(original)
        retained.write_bytes(original + b"\n")
        tampered = check(installer, home, ["install", "--version", version], 3)
        assert tampered["diagnostics"][0]["code"] == "migra.release.bundle_invalid", tampered
        retained.write_bytes(original)

        if args.packaging:
            packaging(home, files, version, executable, target)
        binary.write_bytes(b"changed")
        integrity = check(installer, home, ["install", "--version", version], 3)
        assert integrity["diagnostics"][0]["code"] == "migra.release.archive_invalid", integrity
    print("Pinned offline install, cache replay, list, activation CAS, foreign entry and tamper checks passed.")


if __name__ == "__main__":
    main()
