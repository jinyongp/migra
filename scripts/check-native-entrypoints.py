"""Exercise binaries built for the runner, including their machine output."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def invoke(binary, *arguments, cwd=None):
    result = subprocess.run([binary, *arguments], cwd=cwd, capture_output=True, timeout=30)
    assert result.returncode == 0 and not result.stderr, result
    return result.stdout


def check_help(migra, installer):
    with tempfile.TemporaryDirectory(prefix="migra-native-help-") as directory:
        root = invoke(migra, "--help", cwd=directory)
        assert invoke(migra, cwd=directory) == root
        assert b"Migration workflow" in root and b"More help" in root, root
        assert b"\x1b" not in root, root
        group = invoke(migra, "plan", "--help", "--color", "never", cwd=directory)
        assert b"migra plan <command>" in group and b"\x1b" not in group, group
        structured = invoke(migra, "plan", "--help", "--output", "json", "--color", "always", cwd=directory)
        assert b"\x1b" not in structured and len(structured.splitlines()) == 1, structured
        data = json.loads(structured)["data"]
        assert data["path"] == ["plan"] and data["specs"], data
        assert data["text"].splitlines() == group.decode("utf-8").splitlines(), data
        install = invoke(installer, "--help", cwd=directory)
        assert invoke(installer, cwd=directory) == install == invoke(installer, "-h", cwd=directory)
        for option in (b"--bundle <file>", b"--bundle-sha256 <digest>", b"--if-revision <revision>"):
            assert option in install, install
        assert b"\x1b" not in install and not any(Path(directory).iterdir()), install


def terminal_help(binary, columns, environment):
    import errno
    import fcntl
    import pty
    import select
    import struct
    import termios

    master, slave = pty.openpty()
    deadline = time.monotonic() + 30
    output = bytearray()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, columns, 0, 0))
        with subprocess.Popen(
            [binary, "--help"], stdout=slave, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, env=environment,
        ) as process:
            os.close(slave)
            slave = None
            try:
                while True:
                    remaining = max(0, deadline - time.monotonic())
                    ready, _, _ = select.select([master], [], [], remaining)
                    if not ready:
                        raise TimeoutError(f"Timed out reading {binary.name} help from a terminal")
                    try:
                        chunk = os.read(master, 4096)
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        break  # Linux signals end of the slave with EIO.
                    if not chunk:
                        break
                    output.extend(chunk)
                _, error = process.communicate(timeout=max(0.1, deadline - time.monotonic()))
                assert process.returncode == 0 and not error, (process.returncode, error)
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)
        if slave is not None:
            os.close(slave)
    return bytes(output).replace(b"\r\n", b"\n")


def check_terminal_help(migra, installer):
    color = os.environ | {"TERM": "xterm-256color"}
    color.pop("NO_COLOR", None)
    quiet = color | {"NO_COLOR": "1"}
    for binary in (migra, installer):
        wide = terminal_help(binary, 80, color)
        assert b"\x1b[1mUsage\x1b[0m" in wide and b"\x1b[36m" in wide, wide
        plain = terminal_help(binary, 80, quiet)
        assert b"\x1b" not in plain and b"Usage\n" in plain, plain
        assert terminal_help(binary, 80, color | {"TERM": "dumb"}) == plain
        narrow = terminal_help(binary, 40, quiet)
        assert narrow != plain and max(map(len, narrow.splitlines())) <= 39, narrow


def check_rejection(binary, command_name, code):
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
    assert result["diagnostics"][0]["code"] == code, result


def check_project_initialization(binary):
    with tempfile.TemporaryDirectory(prefix="migra-native-init-") as directory:
        root = Path(directory).resolve(strict=True)
        source = root / "source"
        home = root / "home"
        source.mkdir()
        home.mkdir()
        result = subprocess.run(
            [binary, "init", "--project-id", "native-fixture", "--no-input", "--output", "json"],
            cwd=source, env=os.environ | {"HOME": str(home), "USERPROFILE": str(home)},
            capture_output=True, timeout=70,
        )
        report = json.loads(result.stdout) if result.stdout else {}
        assert result.returncode == 0 and report.get("outcome") == "succeeded", (
            result.returncode,
            report.get("effect_status"),
            [(diagnostic["code"], diagnostic["message"]) for diagnostic in report.get("diagnostics", [])],
            result.stderr,
        )
        assert (source / "migra.toml").is_file() and (source / "migra.lock.json").is_file()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", help="Expected native Rust target")
    parser.add_argument("--project-init", action="store_true", help="Check project initialization only")
    options = parser.parse_args()
    directory = (Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug").resolve()
    suffix = ".exe" if os.name == "nt" else ""
    migra = directory / f"migra{suffix}"
    installer = directory / f"migra-install{suffix}"
    if options.project_init:
        check_project_initialization(migra)
        return
    repository = Path(__file__).resolve().parent.parent
    target = options.target or subprocess.check_output(
        ["rustc", "--print", "host-tuple"], cwd=repository, text=True, timeout=30,
    ).strip()
    source = os.environ.get("GITHUB_SHA") or subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repository, text=True, timeout=30,
    ).strip()
    check_help(migra, installer)
    if os.name == "posix":
        check_terminal_help(migra, installer)
    result = json.loads(invoke(migra, "version", "--output", "json"))
    assert result["outcome"] == "succeeded", result
    identity = result["data"]
    assert identity["target"] == target, identity
    assert identity["source_commit"] == source, identity
    image = migra.read_bytes()
    assert identity["executable_digest"] == "sha256:" + hashlib.sha256(image).hexdigest(), identity
    # Only test builds can send D1 requests to another address.
    assert b"https://api.cloudflare.com" in image and b"MIGRA_ATOMIC_D1_ORIGIN" not in image
    assert invoke(installer, "--version").startswith(b"migra-install ")
    check_rejection(migra, "migra", "migra.input.invalid_command")
    check_rejection(installer, "migra-install", "migra.input.invalid_argument")
    config = (repository / "crates/migra-authoring/fixtures/project.toml").resolve()
    document = json.loads(invoke(migra, "document", "check", "--source-file", config, "--output", "json"))
    assert document["data"]["kind"] == "migra.project", document
    assert document["data"]["gate"]["checked_layers"] == ["toml.syntax", "document.schema", "document.normalization"], document
    check_project_initialization(migra)


if __name__ == "__main__":
    main()
