#!/usr/bin/env python3
"""Build deterministic payloads and prepare an exact SHA-256-verified Releaseway asset set."""
import argparse
from contextlib import nullcontext
import gzip
from hashlib import sha256
from http.client import HTTPException
from io import BytesIO
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from datetime import datetime, timezone
import tomllib
from urllib.request import Request, urlopen
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo
import zlib

ROOT = Path(__file__).resolve().parent
VERSION = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}")
COMMIT = re.compile(r"[a-f0-9]{40}")
TARGETS = {
    "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin", "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc",
}
MAX_ASSETS = 128
MAX_BYTES = 512 * 1024 * 1024
INSTALL_RUNNERS = {
    "x86_64-unknown-linux-gnu": "ubuntu-24.04",
    "aarch64-unknown-linux-gnu": "ubuntu-24.04-arm",
    "x86_64-apple-darwin": "macos-15-intel",
    "aarch64-apple-darwin": "macos-26",
    "x86_64-pc-windows-msvc": "windows-2025",
    "aarch64-pc-windows-msvc": "windows-11-arm",
}
INSTALL_TARGETS = set(INSTALL_RUNNERS)
HOMEBREW_TARGETS = {target for target in INSTALL_TARGETS if "windows" not in target}
PAGES_FILES = ("install.sh", "install.ps1", "update.json")
PAGES_ARCHIVE = "installer-assets.zip"
PAGES_FILE_LIMIT = 1_048_576
PAGES_ARCHIVE_LIMIT = 128 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact_version(value):
    require(isinstance(value, str) and len(value) <= 96 and VERSION.fullmatch(value), "Expected an exact release version")
    require(all(token and (not token.isdecimal() or token == "0" or token[0] != "0")
                for token in value.partition("-")[2].split(".")) if "-" in value else True,
            "Expected a canonical prerelease version")
    return value


def require_stable_installers():
    missing = sorted(TARGETS - INSTALL_TARGETS)
    require(not missing, "Stable publication requires native installers for " + ", ".join(missing))


def check_publication(args):
    if "-" not in args.version:
        require_stable_installers()


def build_matrix(_args):
    print(json.dumps({"include": [{"target": target, "runner": runner} for target, runner in INSTALL_RUNNERS.items()]}))


def artifact(path):
    require(path.is_file() and not path.is_symlink(), "Expected a regular release asset")
    require(path.stat().st_size <= MAX_BYTES, "Release asset exceeds the byte budget")
    with path.open("rb") as source:
        digest = sha256()
        length = 0
        for chunk in iter(lambda: source.read(65_536), b""):
            length += len(chunk)
            require(length <= MAX_BYTES, "Release asset exceeds the byte budget")
            digest.update(chunk)
    return {"digest": "sha256:" + digest.hexdigest(), "byte_length": str(length)}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate release metadata field")
        result[key] = value
    return result


def document(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 1_048_576, "Expected bounded release metadata")
    with path.open("rb") as source:
        data = source.read(1_048_577)
    require(len(data) <= 1_048_576, "Release metadata exceeds the byte budget")
    return json.loads(data, object_pairs_hook=unique_object)


def save_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def archive(args):
    executable = "migra.exe" if "windows" in args.target else "migra"
    entries = [(executable, "executable", args.executable), ("schema.json", "schema", args.schema)]
    if args.license:
        entries.append(("LICENSE", "license", args.license))
    if args.completion:
        entries.append(("completion.sh", "completion", args.completion))
    if args.selector:
        require("windows" in args.target, "The native selector member is Windows-only")
        entries.append(("migra-selector.exe", "selector", args.selector))
    require("windows" not in args.target or args.selector, "A Windows payload requires its native selector")
    members = []
    with tarfile.open(args.output, "x", format=tarfile.USTAR_FORMAT) as package:
        for name, role, path in sorted(entries):
            identity = artifact(path)
            executable_bit = role in ("executable", "selector")
            info = tarfile.TarInfo(name)
            info.mode = 0o700 if executable_bit else 0o600
            info.size = int(identity["byte_length"])
            require(info.size > 0, "Required archive member is empty")
            with path.open("rb") as data:
                package.addfile(info, data)
            members.append(dict(path=name, role=role, blob=identity, executable=executable_bit))
    inventory = dict(target=args.target, archive=artifact(args.output),
                     members=members, executable_member=executable)
    if args.selector:
        inventory["selector_member"] = "migra-selector.exe"
    save_json(args.inventory, inventory)



def canonical_json(value):
    # Distribution metadata consists of ASCII identifiers and safe integers.
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    require(payload.isascii(), "Expected ASCII release metadata")
    return payload.encode("ascii")


def canonical_ref(kind, scope, value):
    payload = canonical_json(value)
    return dict(kind=kind, format_revision=1, byte_length=str(len(payload)),
                digest="sha256:" + sha256(scope.encode("ascii") + b"\0" + payload).hexdigest())


def relative_asset(role, target, path, base):
    return dict(id=f"{role}-{target}", role=role, filename=path.name, blob=artifact(path),
                locations=[f"{base}/{path.name}"])


def shell_text(text, replacements):
    for key, value in replacements.items():
        text = text.replace(f"@{key}@", value)
    require(not re.search(r"@[A-Z_]+@", text), "Bootstrap template has an unresolved input")
    return text


def check_product(path, installer, version, commit, target):
    output = subprocess.check_output(
        [path, "version", "--output", "json"], timeout=30,
    )
    data = json.loads(output)["data"]
    require(data["product"] == "migra" and data["version"] in (version, f"{version}+local")
            and data["source_commit"] == commit and data["target"] == target
            and data["executable_digest"] == artifact(path)["digest"],
            "CLI version, source, target or executable digest differs from the release plan")
    reported = subprocess.check_output([installer, "--version"], text=True, timeout=30).strip()
    require(reported == f"migra-install {version}", "Installer version differs from the release plan")
    completion = subprocess.check_output([path, "completion", "bash", "--output", "json"], timeout=30)
    return json.loads(completion)["data"]["content"]


def build_files(target, directory):
    names = ("migra.exe", "migra-install.exe", "completion.sh", "migra-selector.exe") \
        if target.endswith("-pc-windows-msvc") else ("migra", "migra-install", "completion.sh")
    return [directory / name for name in names]


def build_identity(version, commit, target, directory):
    return dict(version=version, commit=commit, target=target,
                blobs={path.name: artifact(path) for path in build_files(target, directory)})


def homebrew_members(descriptor, assets):
    directory = descriptor.parent
    return {"bundle.json": descriptor, **{entry["path"]: directory / entry["path"] for entry in assets}}


def homebrew_archive(path, descriptor, assets):
    members = homebrew_members(descriptor, assets)
    pin = artifact(descriptor)["digest"].encode("ascii")
    with (
        path.open("xb") as output,
        gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as package,
    ):
        for name, source in sorted(members.items()):
            entry = tarfile.TarInfo(name)
            entry.size = source.stat().st_size
            entry.mode = 0o644
            with source.open("rb") as stream:
                package.addfile(entry, stream)
        entry = tarfile.TarInfo("bundle.sha256")
        entry.size = len(pin)
        entry.mode = 0o644
        package.addfile(entry, BytesIO(pin))


def check_homebrew_archive(path, descriptor, assets):
    expected = {name: artifact(source) for name, source in homebrew_members(descriptor, assets).items()}
    pin = expected["bundle.json"]["digest"].encode("ascii")
    expected["bundle.sha256"] = {"byte_length": str(len(pin)), "digest": "sha256:" + sha256(pin).hexdigest()}
    with tarfile.open(path, mode="r|gz") as package:
        for member in package:
            blob = expected.pop(member.name, None)
            require(blob and member.isfile()
                    and member.size == int(blob["byte_length"]), "Invalid Homebrew archive inventory")
            with package.extractfile(member) as source:
                digest = sha256()
                for chunk in iter(lambda: source.read(65_536), b""):
                    digest.update(chunk)
            require(f"sha256:{digest.hexdigest()}" == blob["digest"], "Homebrew archive member differs from release")
    require(not expected, "Incomplete Homebrew archive")


def prepare(args):
    require(REPOSITORY.fullmatch(args.repository), "Expected an exact GitHub repository")
    builds = {}
    for item in args.build:
        target, separator, directory = item.partition("=")
        require(separator and directory and target in TARGETS and target not in builds,
                "Unknown, unsupported or duplicate native installer target")
        builds[target] = Path(directory)
    if args.publication:
        require(builds.keys() == INSTALL_TARGETS, "Release must contain every supported installer target")

    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out
    origin = f"https://github.com/{args.repository}"
    base = f"{origin}/releases/download/v{args.version}"
    source = dict(repository=origin, commit=args.commit, tag=f"v{args.version}",
                  workflow_repository=origin, workflow_path=".github/workflows/release.yml",
                  workflow_commit=args.commit)
    # Use source time so preparing the same release does not change its identity.
    published_at = datetime.fromtimestamp(args.source_epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    schema_path = out / "schemas.json"
    schema = {path.name: json.loads(path.read_bytes())
              for path in sorted((ROOT.parent / "crates/migra-contracts/schemas").glob("*.schema.json"))}
    require(schema, "Missing bundled protocol schemas")
    save_json(schema_path, schema)
    schema_ref = dict(kind="migra.schemas", format_revision=1, **artifact(schema_path))
    reader_profiles = [dict(id="migra.cli.protocol", revision=1, digest=schema_ref["digest"])]
    for profile in ("sqlite-local-v1", "d1-rest-v1", "sqlite-local-v2", "d1-rest-v2", "postgres-tcp-v1"):
        runtime = canonical_ref("migra.data", "migra/data/1/jcs-rfc8785-v1",
                                dict(kind="migra.builtin_profile", profile=profile, version=1))
        reader_profiles.append(dict(id=profile, revision=1, digest=runtime["digest"]))
    profiles = dict(
        cli_api_versions=[1], installer_api_versions=[1], schema_bundle=schema_ref,
        reader_profiles=reader_profiles,
        writer_profiles=[], control_profiles=[],
    )
    schema_asset = dict(id="cli-schemas", role="schema", filename=schema_path.name,
                        blob=artifact(schema_path), locations=[f"{base}/{schema_path.name}"])
    support = dict(native_installer_targets=sorted(INSTALL_TARGETS), installer_api=1)
    support_ref = canonical_ref("migra.support", "migra/support/1/jcs-rfc8785-v1", support)
    platforms = []
    evidence = []
    for target, directory in sorted(builds.items()):
        if args.publication:
            require(document(directory / "build.json") == build_identity(args.version, args.commit, target, directory),
                    "Verified native build identity differs from the release plan")
        executable, native_installer, completion, *selector = build_files(target, directory)
        if args.check_product:
            completion_text = check_product(executable, native_installer, args.version, args.commit, target)
        else:
            completion_text = completion.read_text(encoding="utf-8")
        require(completion_text, "Missing generated Bash completion")
        installer = out / f"migra-install-{target}"
        shutil.copy2(native_installer, installer)
        sbom = out / f"{target}.sbom.json"
        with (ROOT.parent / "Cargo.lock").open("rb") as lock:
            packages = tomllib.load(lock)["package"]
        save_json(sbom, {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                         "metadata": {"properties": [{"name": "migra:inventory", "value": "workspace Cargo.lock"}]},
                         "components": [{"type": "library", "name": p["name"], "version": p["version"]}
                                        for p in packages if "source" in p]})
        payload = out / f"migra-{target}.tar"
        inventory = out / f".{target}-inventory.json"
        generated = out / f".{target}-completion.sh"
        generated.write_text(completion_text, encoding="utf-8")
        archive(argparse.Namespace(target=target, executable=executable, schema=schema_path,
                                   license=args.license, completion=generated,
                                   selector=selector[0] if selector else None,
                                   output=payload, inventory=inventory))
        info = document(inventory)
        inventory.unlink()
        generated.unlink()
        artifact_roles = [("archive", payload), ("installer", installer), ("sbom", sbom)]
        chosen = {role: relative_asset(role, target, path, base) for role, path in artifact_roles}
        build_info = dict(source=source, version=args.version, target=target,
                          executable=artifact(executable), installer=chosen["installer"]["blob"])
        if selector:
            build_info["selector"] = artifact(selector[0])
        build_ref = canonical_ref("migra.build", "migra/build/1/jcs-rfc8785-v1", build_info)
        evidence.append(build_ref)
        platforms.append(dict(target=target, **chosen, members=info["members"],
                              executable_member=info["executable_member"], prerequisites=[],
                              provenance=build_ref, native_conformance=build_ref))
        if "selector_member" in info:
            platforms[-1]["selector_member"] = info["selector_member"]
    manifest = dict(kind="migra.release", format_revision=1, id=f"migra-{args.version}",
                    product="migra", version=args.version, source=source, published_at=published_at,
                    profiles=profiles, platforms=platforms, shared_assets=[schema_asset], bootstrap=[],
                    support_policy=support_ref, build_evidence=evidence)
    manifest_ref = canonical_ref("migra.release", "migra/release/1/jcs-rfc8785-v1", manifest)

    sh_cases = []
    ps_cases = []
    target_bundles = {}
    for selected in platforms:
        target = selected["target"]
        filenames = [selected[role] for role in ("archive", "installer", "sbom")] + [schema_asset]
        entries = [dict(path=item["filename"], role=item["role"], blob=item["blob"]) for item in filenames]
        descriptor = out / f"{target}-bundle.json"
        save_json(descriptor, dict(kind="migra.install_bundle", format_revision=2, release_manifest=manifest,
                                   manifest_ref=manifest_ref, targets=[target], assets=entries,
                                   minimum_installer=args.version))
        if target in HOMEBREW_TARGETS and "-" not in args.version:
            homebrew_archive(out / f"migra-homebrew-{target}.tar.gz", descriptor, entries)
        descriptor_blob = artifact(descriptor)
        target_bundles[target] = descriptor_blob
        steps = [(item["path"], item["path"], item["blob"]) for item in entries]
        steps.append((descriptor.name, "bundle.json", descriptor_blob))
        require(len(steps) <= MAX_ASSETS and sum(int(blob["byte_length"]) for _, _, blob in steps) <= MAX_BYTES,
                "Bundle exceeds the installer byte budget")
        installer_name = selected["installer"]["filename"]
        pin = descriptor_blob["digest"]
        sh_cases.append(f"  {target})\n    installer='{installer_name}'\n    bundle_digest='{pin}'\n" + "".join(
            f"    fetch '{upload}' '{filename}' '{blob['digest'][7:]}' '{blob['byte_length']}'\n"
            for upload, filename, blob in steps) + "    ;;")
        ps_cases.append(f"        '{target}' {{\n            $installer = '{installer_name}'\n            $bundleDigest = '{pin}'\n" + "".join(
            f"            Get-Asset '{upload}' '{filename}' '{blob['digest'][7:]}' {blob['byte_length']}\n"
            for upload, filename, blob in steps) + "        }")
    replacements = dict(VERSION=args.version, REPOSITORY=args.repository,
                        SH_CASES="\n".join(sh_cases), PS_CASES="\n".join(ps_cases))
    for name in ("install.sh", "install.ps1"):
        template = (ROOT / "release" / f"{name}.in").read_text(encoding="utf-8")
        (out / name).write_text(shell_text(template, replacements), encoding="utf-8", newline="\n")
    save_json(out / "distribution.json", dict(version=args.version, commit=args.commit,
                                             targets=sorted(builds), manifest=manifest_ref))
    save_json(out / "update.json", update_manifest(args, manifest_ref, target_bundles))
    checksums = [f"{artifact(path)['digest'][7:]}  {path.name}\n" for path in sorted(out.iterdir())]
    (out / "SHA256SUMS").write_text("".join(checksums), encoding="ascii", newline="\n")


def update_manifest(args, manifest, targets):
    return dict(format_revision=1, product="migra", version=args.version, commit=args.commit,
                manifest=manifest, targets=targets)


def recheck(args):
    assets = args.assets
    dist = document(assets / "distribution.json")
    stable = args.publication and "-" not in args.version
    targets = sorted(TARGETS if stable else INSTALL_TARGETS)
    require(not stable or dist["targets"] == targets,
            "A stable release still requires native installers for all six declared targets")
    require(dist["version"] == args.version and dist["commit"] == args.commit
            and dist["targets"] == targets, "Publication identity differs from the plan")
    expected = {"install.sh", "install.ps1", "distribution.json", "SHA256SUMS", "schemas.json", "update.json"}
    target_bundles = {}
    for target in targets:
        bundle_path = assets / f"{target}-bundle.json"
        bundle = document(bundle_path)
        target_bundles[target] = artifact(bundle_path)
        manifest = bundle["release_manifest"]
        require(bundle["format_revision"] == 2 and bundle["targets"] == [target]
                and bundle["manifest_ref"] == dist["manifest"]
                and dist["manifest"] == canonical_ref("migra.release", "migra/release/1/jcs-rfc8785-v1", manifest)
                and manifest["version"] == args.version and manifest["source"]["commit"] == args.commit
                and manifest["source"]["tag"] == f"v{args.version}"
                and sorted(platform["target"] for platform in manifest["platforms"]) == targets,
                "Bundle identity differs from the plan")
        platform = next(item for item in manifest["platforms"] if item["target"] == target)
        expected.add(f"{target}-bundle.json")
        entries = [dict(path=item["filename"], role=item["role"], blob=item["blob"])
                   for item in [platform[role] for role in ("archive", "installer", "sbom")] + manifest["shared_assets"]]
        require(bundle["assets"] == entries, "Bundle asset inventory differs from the manifest")
        for asset in entries:
            require(NAME.fullmatch(asset["path"]) and artifact(assets / asset["path"]) == asset["blob"],
                    "Publication asset differs from its manifest")
            expected.add(asset["path"])
        if target in HOMEBREW_TARGETS and "-" not in args.version:
            name = f"migra-homebrew-{target}.tar.gz"
            check_homebrew_archive(assets / name, bundle_path, entries)
            expected.add(name)
    require(document(assets / "update.json") == update_manifest(args, dist["manifest"], target_bundles),
            "Update index differs from the verified bundles")
    require({path.name for path in assets.iterdir()} == expected, "Publication file set differs from the manifest")
    calculated = [f"{artifact(assets / name)['digest'][7:]}  {name}\n"
                  for name in sorted(expected - {"SHA256SUMS"})]
    require((assets / "SHA256SUMS").read_bytes() == "".join(calculated).encode("ascii"),
            "Publication SHA256SUMS differs from the exact files")


def pages_releases(inventory, alias):
    retained = {}
    for page in inventory:
        for release in page:
            tag = release["tag_name"]
            if release["draft"] or not tag.startswith("v"):
                continue
            assets = {asset["name"]: asset for asset in release["assets"]
                      if asset["name"] in PAGES_FILES and asset["state"] == "uploaded"}
            if len(assets) != len(PAGES_FILES):
                continue
            exact_version(tag[1:])
            require(tag not in retained, f"Duplicate release {tag}")
            for name, asset in assets.items():
                require(type(asset["size"]) is int and 0 < asset["size"] <= PAGES_FILE_LIMIT
                        and re.fullmatch(r"sha256:[a-f0-9]{64}", asset["digest"] or ""),
                        f"Missing size or SHA-256 for {tag}/{name}")
            if tag == alias:
                require(not release["prerelease"], "The approved alias must be a stable release")
            retained[tag] = assets
    require(alias in retained and "-" not in alias, "The approved alias must be a stable release with all installer files")
    return retained


def fetch_pages_file(url, limit):
    with urlopen(Request(url, headers={"Cache-Control": "no-cache"}), timeout=15) as response:
        require(response.geturl().startswith("https://"), "Expected an HTTPS installer URL")
        data = response.read(limit + 1)
    require(len(data) <= limit, f"Installer site file exceeds the byte limit at {url}")
    return data


def open_pages_archive(site, fetch):
    try:
        return ZipFile(BytesIO(fetch(f"{site}/{PAGES_ARCHIVE}", PAGES_ARCHIVE_LIMIT)))
    except (OSError, ValueError, HTTPException, BadZipFile):
        return nullcontext()


def matches_pages_asset(data, asset):
    return len(data) == asset["size"] and "sha256:" + sha256(data).hexdigest() == asset["digest"]


def reuse_pages_file(previous, site, path, asset, fetch):
    try:
        if previous is None:
            data = fetch(f"{site}/{path}", asset["size"])
        else:
            entry = previous.getinfo(path)
            if entry.file_size != asset["size"] or entry.compress_type != ZIP_DEFLATED:
                return None
            with previous.open(entry) as source:
                data = source.read(asset["size"] + 1)
    except (OSError, ValueError, HTTPException, KeyError, BadZipFile, RuntimeError, zlib.error):
        return None
    return data if matches_pages_asset(data, asset) else None


def prepare_pages(args, fetch=fetch_pages_file):
    require(REPOSITORY.fullmatch(args.repository), "Expected an exact GitHub repository")
    require(args.site.startswith("https://"), "Expected the HTTPS installer site URL")
    alias = f"v{args.alias}"
    retained = pages_releases(json.loads(args.inventory.read_bytes()), alias)
    site = args.site.rstrip("/")
    base = f"https://github.com/{args.repository}/releases/download"
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    reused = downloaded = 0
    with open_pages_archive(site, fetch) as previous, ZipFile(args.output / PAGES_ARCHIVE, "x") as archive:
        reuse_source = "the previous archive" if previous is not None else "published version paths"
        for tag, assets in sorted(retained.items()):
            version = args.output / tag
            version.mkdir(mode=0o700)
            for name in PAGES_FILES:
                path = f"{tag}/{name}"
                asset = assets[name]
                data = reuse_pages_file(previous, site, path, asset, fetch)
                if data is None:
                    data = fetch(f"{base}/{path}", asset["size"])
                    require(matches_pages_asset(data, asset), f"Release asset bytes do not match SHA-256 for {path}")
                    downloaded += 1
                else:
                    reused += 1
                (version / name).write_bytes(data)
                archive.writestr(ZipInfo(path), data, ZIP_DEFLATED)
    for name in PAGES_FILES:
        shutil.copyfile(args.output / alias / name, args.output / name)
    print(f"Reused {reused} verified files from {reuse_source} and downloaded {downloaded} files from GitHub Releases.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    matrix = modes.add_parser("build-matrix")
    matrix.set_defaults(run=build_matrix)
    publication = modes.add_parser("check-publication")
    publication.set_defaults(run=check_publication)
    publication.add_argument("--version", required=True, type=exact_version)
    bundle = modes.add_parser("archive")
    bundle.set_defaults(run=archive)
    bundle.add_argument("--target", choices=sorted(TARGETS), required=True)
    for path in ("executable", "schema", "license", "output", "inventory", "completion", "selector"):
        bundle.add_argument(f"--{path}", type=Path, required=path not in ("license", "completion", "selector"))
    release = modes.add_parser("prepare")
    release.set_defaults(run=prepare)
    release.add_argument("--repository", required=True)
    release.add_argument("--source-epoch", type=int, required=True)
    release.add_argument("--build", action="append", required=True)
    release.add_argument("--out", type=Path, required=True)
    release.add_argument("--license", type=Path)
    release.add_argument("--check-product", action="store_true")
    release.add_argument("--publication", action="store_true")
    recheck_release = modes.add_parser("recheck")
    recheck_release.set_defaults(run=recheck)
    recheck_release.add_argument("--assets", type=Path, required=True)
    recheck_release.add_argument("--publication", action="store_true")
    site = modes.add_parser("prepare-pages")
    site.set_defaults(run=prepare_pages)
    site.add_argument("--inventory", required=True, type=Path)
    site.add_argument("--repository", required=True)
    site.add_argument("--site", required=True)
    site.add_argument("--alias", required=True, type=exact_version)
    site.add_argument("--output", type=Path, required=True)
    for selection in (release, recheck_release):
        selection.add_argument("--version", required=True, type=exact_version)
        selection.add_argument("--commit", required=True)
    args = parser.parse_args()
    try:
        require(args.mode not in {"prepare", "recheck"} or COMMIT.fullmatch(args.commit), "Expected the complete source commit")
        args.run(args)
    except (OSError, ValueError, HTTPException, KeyError, TypeError, StopIteration, subprocess.SubprocessError) as error:
        parser.exit(2, f"Release preparation failed: {error}\n")


if __name__ == "__main__":
    main()
