#!/usr/bin/env python3
"""Build one exact Releaseway source/version in an isolated source projection."""
import argparse
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import tomllib


def locked_dependencies(path):
    with path.open("rb") as source:
        return [package for package in tomllib.load(source)["package"] if "source" in package]


def workspace_version(path, version):
    source = path.read_text(encoding="utf-8")
    heading = re.search(r"(?m)^\[workspace\.package\]$", source)
    if not heading:
        raise ValueError("The release source has no workspace package section")
    end = source.find("\n[", heading.end())
    if end < 0:
        end = len(source)
    replacement, matches = re.subn(r'(?m)^version = "[^"]+"$', f'version = "{version}"', source[heading.end():end])
    if matches != 1:
        raise ValueError("Expected one workspace version to project")
    path.write_text(source[:heading.end()] + replacement + source[end:], encoding="utf-8")


def build(args):
    if not re.fullmatch(r"[0-9a-f]{40}", args.source):
        raise ValueError("Expected the original source SHA from Releaseway")
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?", args.version):
        raise ValueError("Expected a version selected by Releaseway")
    if not re.fullmatch(r"[a-z0-9_.-]+", args.target):
        raise ValueError("Expected an exact Rust target triple")
    repository = Path.cwd()
    with TemporaryDirectory(prefix="migra-release-build-") as temporary:
        stage = Path(temporary)
        snapshot = stage / "source.tar"
        subprocess.run(["git", "archive", "--format=tar", f"--output={snapshot}", args.source], cwd=repository, check=True)
        source = stage / "source"
        source.mkdir(mode=0o700)
        with tarfile.open(snapshot, "r:") as content:
            content.extractall(source, filter="data")
        env = {**os.environ, "MIGRA_SOURCE_COMMIT": args.source, "CARGO_TARGET_DIR": str(stage / "target")}
        lock = source / "Cargo.lock"
        expected = locked_dependencies(lock)
        subprocess.run(["cargo", "fetch", "--locked"], cwd=source, env=env, check=True)
        workspace_version(source / "Cargo.toml", args.version)
        subprocess.run(["cargo", "update", "--workspace", "--offline"], cwd=source, env=env, check=True)
        if expected != locked_dependencies(lock):
            raise ValueError("Release version projection changed registry dependencies")
        subprocess.run(["cargo", "build", "--release", "--locked", "--target", args.target,
                        "-p", "migra-cli", "-p", "migra-installer", "--features",
                        "migra-cli/bundled-sqlite,migra-installer/bundled-sqlite"],
                       cwd=source, env=env, check=True)
        output = stage / "target" / args.target / "release"
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        suffix = ".exe" if "windows" in args.target else ""
        for name in ("migra", "migra-install"):
            executable = name + suffix
            shutil.copy2(output / executable, args.out / executable)
        packaging = runpy.run_path(Path(__file__).with_name("release-assets.py"))
        if args.target in packaging["INSTALL_TARGETS"]:
            completion = packaging["check_product"](args.out / "migra", args.out / "migra-install",
                                                    args.version, args.source, args.target)
            completion_path = args.out / "completion.sh"
            completion_path.write_text(completion, encoding="utf-8", newline="\n")
            packaging["save_json"](args.out / "build.json", packaging["build_identity"](
                args.version, args.source, args.target, args.out,
            ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("source", "version", "target"):
        parser.add_argument(f"--{option}", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        build(args)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Native release build failed: {error}\n")


if __name__ == "__main__":
    main()
