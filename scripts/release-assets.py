#!/usr/bin/env python3
"""Build deterministic payloads and prepare an exact signed Releaseway asset set."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory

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
MAX_TRUST_BYTES = 1_048_576


def require(condition, message):
    if not condition:
        raise ValueError(message)


def exact_version(value):
    require(isinstance(value, str) and len(value) <= 96 and VERSION.fullmatch(value), "Expected an exact release version")
    require(all(token and (not token.isdecimal() or token == "0" or token[0] != "0")
                for token in value.partition("-")[2].split(".")) if "-" in value else True,
            "Expected a canonical prerelease version")
    return value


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


def check_signed_metadata(value):
    # Release build metadata uses ASCII identities and exact safe integers.
    # This subset has the same ordering and number encoding as the native JCS codec.
    if isinstance(value, dict):
        for key, child in value.items():
            check_signed_metadata(key)
            check_signed_metadata(child)
    elif isinstance(value, list):
        for child in value:
            check_signed_metadata(child)
    elif isinstance(value, str):
        require(value.isascii(), "Release signature input requires ASCII metadata")
    elif isinstance(value, int):
        require(abs(value) < 2**53, "Release signature input contains an unsafe integer")
    elif value is not None:
        raise ValueError("Release signature input contains an unsupported value")


def signed_subject(value):
    check_signed_metadata(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def archive(args):
    executable = "migra.exe" if "windows" in args.target else "migra"
    entries = [(executable, "executable", args.executable), ("schema.json", "schema", args.schema),
               ("LICENSE", "license", args.license)]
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
    save_json(args.inventory, dict(target=args.target, archive=artifact(args.output),
                                   members=members, executable_member=executable))


def manifest(args):
    declaration = document(args.inputs)
    require(declaration.get("kind") == "migra.release" and declaration.get("format_revision") == 1
            and declaration.get("product") == "migra", "Expected v1 release manifest inputs")
    require(declaration.get("version") == args.version, "Release version differs from the prepared plan")
    source = declaration["source"]
    require(source["commit"] == args.commit and source["tag"] == f"v{args.version}", "Release source differs from the prepared plan")
    for platform in declaration["platforms"]:
        require(platform["target"] in TARGETS, "Unknown release target")
        for role in ("archive", "installer", "sbom"):
            item = platform[role]
            require(NAME.fullmatch(item["filename"]), "Invalid release asset filename")
            identity = artifact(args.assets / item["filename"])
            require(item.get("blob") in (None, identity), "Predeclared asset identity differs from the artifact")
            item["blob"] = identity
    # The bytes for external signature/provenance are the canonical subject.
    args.output.write_bytes(signed_subject(declaration))


def shell_text(text, replacements):
    for key, value in replacements.items():
        text = text.replace(f"@{key}@", value)
    require(not re.search(r"@[A-Z_]+@", text), "Bootstrap template has an unresolved input")
    return text


def trust_input(path):
    identity = artifact(path)
    require(int(identity["byte_length"]) <= MAX_TRUST_BYTES, "Bootstrap trust file exceeds its byte budget")
    payload = path.read_bytes()
    require("sha256:" + sha256(payload).hexdigest() == identity["digest"], "Bootstrap trust file changed")
    return payload, identity


def bootstrap_trust(path):
    policy_bytes, identity = trust_input(path)
    policy = json.loads(policy_bytes, object_pairs_hook=unique_object)
    references = policy["trust"]["roots"]
    require(len(references) <= 8, "Trust root budget exceeded")
    roots = {}
    for reference in references:
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", reference["digest"]), "Invalid trust root reference")
        name = reference["digest"][7:] + ".json"
        payload, root = trust_input(path.parent.parent / name)
        require(reference == root and name not in roots, "Independent trust root differs from approved bytes")
        roots[name] = payload.decode("utf-8")
    revocation, _ = trust_input(path.with_name("revocation.json"))
    payload = json.dumps({
        "policy": policy_bytes.decode("utf-8"),
        "revocation": revocation.decode("utf-8"),
        "roots": roots,
    }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    require(len(payload) <= MAX_TRUST_BYTES, "Bootstrap trust package exceeds its byte budget")
    return policy, identity["digest"][7:], payload


def bootstrap(args):
    key = args.repository
    require(REPOSITORY.fullmatch(key) and all(part not in {".", ".."} for part in key.split("/")), "Expected a GitHub owner/repository")
    plans = {}
    assets = {}
    trust_assets = {}
    roots = []
    approvals = {}
    policy_digests = set()
    for path in args.trust_policy:
        policy, digest, trust = bootstrap_trust(path)
        require(policy["target"] not in approvals, "Duplicate independent bootstrap policy")
        approvals[policy["target"]] = (policy, trust)
        policy_digests.add(digest)
    for bundle_path in args.bundle:
        bundle = document(bundle_path)
        release = bundle["release_manifest"]
        require(bundle["kind"] == "migra.install_bundle" and bundle["format_revision"] == 1, "Expected a v1 install bundle")
        require(release["version"] == args.version and release["source"]["tag"] == f"v{args.version}"
                and release["source"]["commit"] == args.commit, "Signed bundle differs from the prepared release identity")
        require(release["source"]["repository"] == f"https://github.com/{key}", "Signed bundle repository differs from the publisher")
        require(len(bundle["targets"]) == 1, "Bootstrap expects one exact target per bundle")
        target, = bundle["targets"]
        require(target in TARGETS and target not in plans, "Duplicate or unsupported target bundle")
        require(0 < len(bundle["assets"]) <= MAX_ASSETS, "Bundle asset count exceeds limits")
        profiles = bundle["verifier_profile"]
        require(profiles["id"] == "migra.sigstore.offline" and profiles["revision"] == 1, "Unexpected offline verifier profile")
        policy, trust = approvals.get(target, (None, None))
        require(policy and policy["trust"]["accepted_verifier"] == profiles, "An independent bootstrap policy must approve the exact verifier")
        advertised = next(platform for platform in release["platforms"] if platform["target"] == target)
        installer = advertised["installer"]["blob"]
        require(policy["installer_digest"] == installer["digest"], "Independent bootstrap policy rejects the installer image")
        public_names = {advertised[role]["blob"]["digest"]: advertised[role]["filename"]
                        for role in ("installer", "archive", "sbom")}
        names = set()
        steps = []
        total = 0
        for entry in bundle["assets"]:
            filename = entry["path"]
            require(NAME.fullmatch(filename) and filename not in names and filename not in {"bundle.json", "bootstrap-trust.json", "migra-install", "migra-install.exe"}, "Invalid or ambiguous bootstrap asset filename")
            names.add(filename)
            path = bundle_path.parent / filename
            identity = artifact(path)
            require(identity == entry["blob"], "Declared package identity differs from the artifact")
            total += int(identity["byte_length"])
            require(total <= MAX_BYTES, "Bundle exceeds the bootstrap byte budget")
            upload = public_names.get(identity["digest"], f"{target}-{filename}")
            require(NAME.fullmatch(upload) and upload not in {"install.sh", "install.ps1", "distribution.json", "SHA256SUMS"}, "Invalid public Release asset name")
            require(upload not in assets or assets[upload][1] == identity, "A public asset name has conflicting bytes")
            assets[upload] = (path, identity)
            steps.append((upload, filename, identity))
        installer_paths = [name for _, name, identity in steps if identity == installer]
        require(len(installer_paths) == 1, "Package must contain its exact installer image")
        descriptor = f"{target}-bundle.json"
        require(descriptor not in assets, "Bundle descriptor name collides with a release asset")
        assets[descriptor] = (bundle_path, artifact(bundle_path))
        steps.append((descriptor, "bundle.json", assets[descriptor][1]))
        trust_asset = f"{target}-bootstrap-trust.json"
        trust_digest = sha256(trust).hexdigest()
        trust_assets[trust_asset] = trust
        steps.append((trust_asset, "bootstrap-trust.json", {
            "digest": f"sha256:{trust_digest}", "byte_length": str(len(trust)),
        }))
        root = bundle["release_evidence"]["manifest_ref"]
        signed = signed_subject(release)
        identity = {"kind": "migra.release", "format_revision": 1, "byte_length": str(len(signed)),
                    "digest": "sha256:" + sha256(b"migra/release/1/jcs-rfc8785-v1\0" + signed).hexdigest()}
        require(root == identity, "The bundle does not name the exact manifest bytes")
        roots.append(root)
        plans[target] = (installer_paths[0], trust_digest, steps)
    require(plans and all(root == roots[0] for root in roots), "All platform packages must describe the same signed manifest")
    if args.publication:
        preview = "-" in args.version and plans.keys() == {"x86_64-unknown-linux-gnu"}
        require(preview or plans.keys() == TARGETS, "The signed platform set differs from the planned publication profile")
        require(plans.keys() == {item["target"] for item in release["platforms"]},
                "The signed manifest advertises a different platform set from the publishing bytes")
        require(policy_digests == set(args.approved_policy) and policy_digests,
                "Bootstrap requires the independently approved policy digest for each target")
    require(not assets.keys() & trust_assets.keys(), "Bootstrap trust name collides with a release asset")
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for filename, (path, identity) in sorted(assets.items()):
        destination = args.out / filename
        shutil.copyfile(path, destination)
        require(artifact(destination) == identity, "Source asset changed during packaging")
    for filename, payload in sorted(trust_assets.items()):
        (args.out / filename).write_bytes(payload)
    sh_cases = []
    ps_cases = []
    for target, (executable, trust_digest, steps) in sorted(plans.items()):
        sh_cases.append(f"  {target})\n    installer='{executable}'\n    bootstrap_digest='{trust_digest}'\n" + "".join(
            f"    fetch '{upload}' '{filename}' '{identity['digest'][7:]}' '{identity['byte_length']}'\n"
            for upload, filename, identity in steps) + "    ;;")
        ps_cases.append(f"        '{target}' {{\n            $installer = '{executable}'\n            $bootstrapDigest = '{trust_digest}'\n" + "".join(
            f"            Get-Asset '{upload}' '{filename}' '{identity['digest'][7:]}' {identity['byte_length']}\n"
            for upload, filename, identity in steps) + "        }")
    substitutions = dict(VERSION=args.version, REPOSITORY=key, SH_CASES="\n".join(sh_cases), PS_CASES="\n".join(ps_cases))
    for name in ("install.sh", "install.ps1"):
        template = (ROOT / "release" / f"{name}.in").read_text(encoding="utf-8")
        (args.out / name).write_text(shell_text(template, substitutions), encoding="utf-8")
    save_json(args.out / "distribution.json", dict(version=args.version, commit=args.commit,
                                                    targets=sorted(plans), manifest=roots[0],
                                                    trust_revisions={target: approvals[target][0]["trust"]["revision"] for target in plans}))
    checksums = []
    for path in sorted(args.out.iterdir()):
        checksums.append(f"{artifact(path)['digest'][7:]}  {path.name}\n")
    (args.out / "SHA256SUMS").write_text("".join(checksums), encoding="ascii")


def verify_release(args):
    """A publisher verifies its exact host package with independently approved trust."""
    require(re.fullmatch(r"[0-9a-f]{64}", args.approved_policy), "Expected an independent policy SHA-256")
    bundle = document(args.bundle)
    version = bundle["release_manifest"]["version"]
    require(version == args.version, "Release version differs from the prepared plan")
    policy = args.trust / version / "policy.json"
    require(artifact(policy)["digest"] == f"sha256:{args.approved_policy}", "Publication policy differs from the independently approved bytes")
    approval = document(policy)
    target = approval["target"]
    require(bundle["targets"] == [target], "The package target differs from approved publication trust")
    platform = next(item for item in bundle["release_manifest"]["platforms"] if item["target"] == target)
    require(platform["installer"]["blob"]["digest"] == approval["installer_digest"], "Publication policy rejects the package installer")
    candidates = [item for item in bundle["assets"] if item["blob"] == platform["installer"]["blob"]]
    require(len(candidates) == 1 and NAME.fullmatch(candidates[0]["path"]), "The package must contain its exact installer image")
    with TemporaryDirectory(prefix="migra-release-admission-") as workspace:
        workspace = Path(workspace)
        private = workspace / ".migra"
        trust = private / "release-trust"
        pinned = trust / version
        for directory in (private, trust, pinned):
            directory.mkdir(mode=0o700)
        revocation = policy.parent / "revocation.json"
        for path in (policy, revocation):
            artifact(path)
            output = pinned / path.name
            shutil.copyfile(path, output)
            output.chmod(0o600)
        require(artifact(pinned / "policy.json")["digest"] == f"sha256:{args.approved_policy}", "Approved trust changed during verification")
        roots = approval["trust"]["roots"]
        require(len(roots) <= 8, "Trust root budget exceeded")
        for root in roots:
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", root["digest"]), "Invalid trust root reference")
            name = root["digest"][7:] + ".json"
            source = args.trust / name
            require(artifact(source) == root, "Independent trust root differs from approved bytes")
            output = trust / name
            shutil.copyfile(source, output)
            output.chmod(0o600)
        installer = workspace / ("migra-install.exe" if "windows" in target else "migra-install")
        source = args.bundle.parent / candidates[0]["path"]
        require(artifact(source) == candidates[0]["blob"], "Authorized installer bytes are missing or changed")
        shutil.copyfile(source, installer)
        require(artifact(installer) == candidates[0]["blob"], "Installer changed during admission")
        installer.chmod(0o700)
        env = {"PATH": os.defpath, "HOME": str(workspace), "TMPDIR": str(workspace)}
        admitted = subprocess.run([installer, "install", "--bundle", args.bundle.resolve(), "--no-input", "--api-version", "1", "--output", "json"],
                                  env=env, capture_output=True, check=False, timeout=180)
        require(admitted.returncode == 0, "Native offline verification rejected the release package")
        result = json.loads(admitted.stdout, object_pairs_hook=unique_object)["data"]
        require(result["version"] == version and result["target"] == target and result["installation_status"] == "installed"
                and result["release_manifest_ref"]["digest"] == bundle["release_evidence"]["manifest_ref"]["digest"],
                "Verified installation identity differs from the publishing input")
        if args.check_product:
            executable = Path(result["executable_path"])
            require(executable.is_relative_to(workspace), "The admitted executable escaped its verification root")
            product = subprocess.run([executable, "version", "--output", "json"], env=env, capture_output=True, check=True, timeout=20)
            actual = json.loads(product.stdout)["data"]
            require(actual["version"] in {version, f"{version}+local"}, "The executable's compiled version differs from the planned release")
            require(actual["source_commit"] == bundle["release_manifest"]["source"]["commit"],
                    "The executable's compiled source differs from the planned release")
            require(actual["target"] == target, "The executable's compiled target differs from the planned release")
            subprocess.run([executable, "--help"], env=env, capture_output=True, check=True, timeout=20)


def site_policy(args):
    names = ["install.sh", "install.ps1"]
    require(len(set(args.retain)) == len(args.retain), "Retained release versions must be unique")
    require(args.alias in args.retain and "-" not in args.alias, "The approved alias must name an explicitly retained stable release")
    save_json(args.output, {
        "releases": {"tags": [f"v{version}" for version in args.retain]},
        "files": [{"from": name, "to": name, "required": True} for name in names],
        "aliases": {"tag": f"v{args.alias}", "files": names},
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    bundle = modes.add_parser("archive")
    bundle.set_defaults(run=archive)
    bundle.add_argument("--target", choices=sorted(TARGETS), required=True)
    for path in ("executable", "schema", "license", "output", "inventory", "completion", "selector"):
        bundle.add_argument(f"--{path}", type=Path, required=path not in ("completion", "selector"))
    release = modes.add_parser("manifest")
    release.set_defaults(run=manifest)
    for path in ("inputs", "assets", "output"):
        release.add_argument(f"--{path}", type=Path, required=True)
    scripts = modes.add_parser("bootstrap")
    scripts.set_defaults(run=bootstrap)
    scripts.add_argument("--repository", required=True)
    scripts.add_argument("--out", type=Path, required=True)
    scripts.add_argument("--bundle", type=Path, action="append", required=True)
    scripts.add_argument("--trust-policy", type=Path, action="append", required=True)
    scripts.add_argument("--approved-policy", action="append", default=[])
    scripts.add_argument("--publication", action="store_true", help="Require the published version's complete platform set")
    verify = modes.add_parser("verify")
    verify.set_defaults(run=verify_release)
    verify.add_argument("--version", required=True, type=exact_version)
    verify.add_argument("--bundle", type=Path, required=True)
    verify.add_argument("--trust", type=Path, required=True)
    verify.add_argument("--approved-policy", required=True)
    verify.add_argument("--check-product", action="store_true")
    site = modes.add_parser("site-policy")
    site.set_defaults(run=site_policy)
    site.add_argument("--retain", required=True, type=exact_version, action="append")
    site.add_argument("--alias", required=True, type=exact_version)
    site.add_argument("--output", type=Path, required=True)
    for selection in (release, scripts):
        selection.add_argument("--version", required=True, type=exact_version)
        selection.add_argument("--commit", required=True)
    args = parser.parse_args()
    try:
        require(args.mode not in {"bootstrap", "manifest"} or COMMIT.fullmatch(args.commit), "Expected the complete source commit")
        args.run(args)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, subprocess.SubprocessError) as error:
        parser.exit(2, f"Release preparation failed: {error}\n")


if __name__ == "__main__":
    main()
