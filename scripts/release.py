#!/usr/bin/env python3
"""Promote one verified Migra commit and confirm its public installer bytes."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import urlopen
from uuid import uuid4


REPOSITORY = "jinyongp/migra"
API = f"repos/{REPOSITORY}"
TAP = "jinyongp/homebrew-tap"
SITE = "https://jinyongp.dev/migra"
PUBLICATION = runpy.run_path(Path(__file__).with_name("release-assets.py"))
TARGETS = sorted(PUBLICATION["TARGETS"])
HOMEBREW_ASSETS = {f"migra-homebrew-{target}.tar.gz" for target in PUBLICATION["HOMEBREW_TARGETS"]}
TAG = re.compile(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
SHA = re.compile(r"[0-9a-f]{40}")
CHECKSUM = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)")
INSTALLERS = ("install.sh", "install.ps1")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def command(*argv):
    return subprocess.check_output(argv, text=True, timeout=120).strip()


def git(*argv):
    return command("git", *argv)


def github(path, *, repository=REPOSITORY):
    return json.loads(command("gh", "api", "--hostname", "github.com", f"repos/{repository}/{path}"))


@contextmanager
def release_lock(path):
    with path.open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def save(path, state):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(state, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def remote_refs(*patterns):
    lines = git("ls-remote", "origin", *patterns).splitlines()
    return {ref: sha for sha, ref in (line.split("\t") for line in lines)}


def checked_out_source():
    require(git("branch", "--show-current") == "develop", "Run from the develop branch.")
    require(not git("status", "--porcelain=v1", "--untracked-files=all"), "Commit worktree changes first.")
    allowed = {f"{prefix}{REPOSITORY}{suffix}" for prefix in (
        "https://github.com/", "git@github.com:", "ssh://git@github.com/",
    ) for suffix in ("", ".git")}
    for options in (("--all",), ("--push", "--all")):
        remotes = git("remote", "get-url", *options, "origin").splitlines()
        require(len(remotes) == 1 and remotes[0] in allowed, f"Expected origin to address only {REPOSITORY}.")
    sha = git("rev-parse", "--verify", "HEAD^{commit}")
    require(SHA.fullmatch(sha), "Expected a complete source commit.")
    return sha


def promote(sha):
    refs = ("refs/heads/develop", "refs/heads/main")
    before = remote_refs(*refs)
    changed = [f"{sha}:{ref}" for ref in refs if before.get(ref) != sha]
    if changed:
        print(f"Promoting {sha} to main", flush=True)
        git("push", "--atomic", "--no-follow-tags", "--recurse-submodules=no", "origin", *changed)
    require(remote_refs(*refs) == dict.fromkeys(refs, sha), "Remote branch heads changed during promotion.")


def require_main(sha):
    require(remote_refs("refs/heads/main").get("refs/heads/main") == sha,
            "The release source must still be the head of origin/main.")


def matching_runs(workflow, branch, sha):
    query = urlencode({"branch": branch, "head_sha": sha, "per_page": 100})
    response = github(f"actions/workflows/{workflow}.yml/runs?{query}")
    return [run for run in response["workflow_runs"] if matches(run, workflow, branch, sha)]


def matches(run, workflow, branch, sha):
    return (run["head_sha"] == sha and run["head_branch"] == branch
            and run["path"] == f".github/workflows/{workflow}.yml"
            and run["head_repository"]["full_name"] == REPOSITORY
            and run["event"] in ("push", "workflow_dispatch"))


def dispatch(path, state, workflow, branch, sha, inputs):
    record = state.get(workflow)
    if record is None:
        record = state[workflow] = {"request": uuid4().hex, "source": sha}
        save(path, state)
        payload = {"ref": branch, "return_run_details": True,
                   "inputs": {**inputs, "request-id": record["request"]}}
        result = subprocess.run(["gh", "api", "--hostname", "github.com", "--method", "POST",
                                 f"{API}/actions/workflows/{workflow}.yml/dispatches", "--input", "-"],
                                input=json.dumps(payload), capture_output=True, text=True, timeout=60)
        if result.returncode:
            if re.search(r"\(HTTP (401|403|404|422)\)", result.stderr):
                del state[workflow]
                save(path, state)
            raise ValueError(f"GitHub rejected or could not confirm the {workflow} dispatch. {result.stderr.strip()}")
        if result.stdout.strip():
            record["run"] = json.loads(result.stdout)["workflow_run_id"]
            save(path, state)
    if "run" not in record:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            runs = [run for run in matching_runs(workflow, branch, record["source"])
                    if run["display_title"] == f"migra-{workflow}-{record['request']}"]
            require(len(runs) <= 1, f"Multiple {workflow} runs match the saved request.")
            if runs:
                record["run"] = runs[0]["id"]
                save(path, state)
                break
            time.sleep(5)
        require("run" in record, f"The saved {workflow} request has no visible run ({record['request']}).")
    return record


def wait(workflow, branch, record, *, resume=False):
    run_id = record["run"]
    link = f"https://github.com/{REPOSITORY}/actions/runs/{run_id}"
    print(f"Waiting for {workflow}  {link}", flush=True)
    started = time.monotonic()
    deadline = started + 60 * 60
    identity_deadline = started + 90
    request_title = f"migra-{workflow}-{record['request']}" if "request" in record else None
    title_verified = False
    while time.monotonic() < deadline:
        try:
            run = github(f"actions/runs/{run_id}")
        except subprocess.CalledProcessError:
            # GitHub can return a new run ID before it finds that run.
            if title_verified or time.monotonic() >= identity_deadline:
                raise
            time.sleep(5)
            continue
        require(matches(run, workflow, branch, record["source"]), f"Workflow identity changed. {link}")
        if request_title is not None and run.get("display_title") != request_title:
            # The dispatch response can expose a run ID before GitHub renders its run-name.
            require(not title_verified and run["status"] != "completed" and time.monotonic() < identity_deadline,
                    f"Workflow request identity changed. {link}")
            time.sleep(5)
            continue
        title_verified = True
        if run["status"] == "completed":
            if run["conclusion"] == "success":
                return run_id
            if not resume:
                raise ValueError(f"{workflow} ended with {run['conclusion']}. {link}")
            rerun = ["gh", "run", "rerun", str(run_id), "--repo", REPOSITORY]
            # Homebrew aggregation requires all native receipts from the same attempt.
            if workflow != "homebrew":
                rerun.append("--failed")
            command(*rerun)
            return wait_for_retry(workflow, branch, record, run["run_attempt"], link)
        time.sleep(15)
    raise ValueError(f"{workflow} is still running. Resume with the same command. {link}")


def wait_for_retry(workflow, branch, record, attempt, link):
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        run = github(f"actions/runs/{record['run']}")
        if run["run_attempt"] > attempt:
            return wait(workflow, branch, record)
        time.sleep(5)
    raise ValueError(f"The {workflow} retry is not visible yet. {link}")


def verify(path, state):
    if "verify" in state:
        return wait("verify", "main", dispatch(path, state, "verify", "main", state["source"], {}), resume=True)
    sha = state["source"]
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        runs = matching_runs("verify", "main", sha)
        if runs:
            run = next((item for item in runs if item["conclusion"] == "success"), runs[0])
            state["verify"] = {"run": run["id"], "source": sha}
            save(path, state)
            return wait("verify", "main", state["verify"])
        time.sleep(5)
    return wait("verify", "main", dispatch(path, state, "verify", "main", sha, {}))


def source_tag(sha):
    refs = remote_refs("refs/tags/v*")
    prefix = "refs/tags/"
    tags = [ref.removeprefix(prefix) for ref, commit in refs.items()
            if TAG.fullmatch(ref.removeprefix(prefix)) and refs.get(f"{ref}^{{}}", commit) == sha]
    require(len(tags) <= 1, "Several stable tags point at this commit.")
    return tags[0] if tags else None


def download(url):
    with urlopen(url, timeout=15) as response:
        require(response.geturl().startswith("https://"), "Installer verification requires HTTPS.")
        content = response.read(1_048_577)
    require(len(content) <= 1_048_576, "Public metadata or script exceeds its byte budget.")
    return content


def published_assets(tag, sha):
    release = github(f"releases/tags/{tag}")
    require(release["tag_name"] == tag and release["immutable"] and not release["draft"] and not release["prerelease"],
            "Expected the exact published stable release.")
    assets = {item["name"]: item["digest"] for item in release["assets"] if item["state"] == "uploaded"}
    base = f"https://github.com/{REPOSITORY}/releases/download/{tag}"
    sums = download(f"{base}/SHA256SUMS")
    require(assets.get("SHA256SUMS") == f"sha256:{hashlib.sha256(sums).hexdigest()}",
            "The published SHA256SUMS digest differs from GitHub's asset digest.")
    expected = {}
    for line in sums.decode("ascii").splitlines():
        match = CHECKSUM.fullmatch(line)
        require(match and match[2] not in expected, "Invalid published SHA256SUMS inventory.")
        expected[match[2]] = f"sha256:{match[1]}"
    require(assets.keys() == expected.keys() | {"SHA256SUMS"} and
            all(assets[name] == digest for name, digest in expected.items()),
            "Published asset names or digests differ from SHA256SUMS.")
    require(set(INSTALLERS) <= expected.keys(), "Published installer scripts are missing.")
    distribution = download(f"{base}/distribution.json")
    require(expected.get("distribution.json") == f"sha256:{hashlib.sha256(distribution).hexdigest()}",
            "The published distribution metadata digest differs from SHA256SUMS.")
    manifest = json.loads(distribution)
    require(manifest["commit"] == sha and manifest["version"] == tag[1:] and manifest["targets"] == TARGETS,
            "The published distribution does not match the required commit, tag and six targets.")
    for target in TARGETS:
        required = {f"{target}-bundle.json", f"migra-{target}.tar", f"{target}.sbom.json"}
        installer = f"migra-install-{target}"
        require(required <= expected.keys() and ({installer, installer + ".exe"} & expected.keys()),
                f"Published assets for {target} are incomplete.")
    homebrew = expected.keys() & HOMEBREW_ASSETS
    require(not homebrew or homebrew == HOMEBREW_ASSETS, "Published Homebrew assets are incomplete.")
    return expected


def install_urls(tag, assets):
    for prefix in ("", f"{tag}/"):
        for name, expected in assets.items():
            url = f"{SITE}/{prefix}{name}"
            require(f"sha256:{hashlib.sha256(download(url)).hexdigest()}" == expected,
                    f"Public installer differs from its release asset. {url}")


def verify_tap(tag, sha, assets):
    tap_head = github("git/ref/heads/main", repository=TAP)["object"]["sha"]
    require(SHA.fullmatch(tap_head), "Expected the tap head to be a complete commit SHA.")
    formula = download(f"https://raw.githubusercontent.com/{TAP}/{tap_head}/Formula/migra.rb").decode("utf-8")
    require(formula.splitlines()[:2] == [f"# releaseway-version: {tag[1:]}", f"# releaseway-source-commit: {sha}"],
            "The public Homebrew Formula does not match the published tag and source.")
    base = f"https://github.com/{REPOSITORY}/releases/download/{tag}"
    sources = {(url, f"sha256:{digest}") for url, digest in re.findall(
        r'^ *url "([^"\n]+)"\n *sha256 "([a-f0-9]{64})"$', formula, flags=re.MULTILINE)}
    require(sources == {(f"{base}/{name}", digest) for name, digest in assets.items()},
            "The public Homebrew Formula does not match the published package URLs and SHA-256 digests.")


def pages_source(state):
    develop = remote_refs("refs/heads/develop")["refs/heads/develop"]
    previous = state.get("pages")
    if previous is None:
        return develop
    original = previous["source"]
    if original != develop and "run" in previous:
        run = github(f"actions/runs/{previous['run']}")
        require(matches(run, "pages", "develop", original),
                "The saved Pages request identity changed.")
        if run["status"] == "completed" and run["conclusion"] in ("failure", "cancelled", "timed_out"):
            require(run["display_title"] == f"migra-pages-{previous['request']}",
                    "The saved Pages request identity changed.")
            del state["pages"]
            return develop
    return original


def publish(path, state, current):
    sha = state["source"]
    if "release" not in state and "tag" not in state:
        require(current == sha, "Check out the saved release source on develop to resume promotion.")
        promote(sha)
    verification_id = verify(path, state)
    tag = source_tag(sha)
    if tag is None or ("release" in state and "tag" not in state):
        require_main(sha)
        resumed = "release" in state
        record = dispatch(path, state, "release", "main", sha,
                          {"publish": "true", "verification-run-id": str(verification_id)})
        wait("release", "main", record, resume=resumed)
        tag = source_tag(sha)
    require(tag, "The successful release run did not create a stable source tag.")
    require(state.get("tag", tag) == tag, "The stable tag differs from the saved release request.")
    assets = published_assets(tag, sha)
    state["tag"] = tag
    save(path, state)
    require_main(sha)
    pages_head = pages_source(state)
    resumed = "pages" in state
    pages = dispatch(path, state, "pages", "develop", pages_head, {"tag": tag, "publish": "true"})
    wait("pages", "develop", pages, resume=resumed)
    install_urls(tag, {name: assets[name] for name in (*INSTALLERS, "update.json") if name in assets})
    homebrew = {name: assets[name] for name in HOMEBREW_ASSETS if name in assets}
    if homebrew:
        require_main(sha)
        resumed = "homebrew" in state
        record = dispatch(path, state, "homebrew", "main", sha, {"tag": tag})
        wait("homebrew", "main", record, resume=resumed)
        verify_tap(tag, sha, homebrew)
    state["complete"] = True
    save(path, state)
    print(f"Published {tag}  {sha}\nhttps://github.com/{REPOSITORY}/releases/tag/{tag}\n{SITE}/install.sh\n{SITE}/install.ps1")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        PUBLICATION["require_stable_installers"]()
        current = checked_out_source()
        directory = Path(git("rev-parse", "--path-format=absolute", "--git-common-dir"))
        with release_lock(directory / "migra-release.lock"):
            path = directory / "migra-release.json"
            state = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"source": current}
            if current != state["source"] and (state.get("complete") or not {"tag", "release"} & state.keys()):
                state = {"source": current}
            require(SHA.fullmatch(state["source"]), "The saved release source is invalid.")
            github("actions/workflows/release.yml")
            github("actions/workflows/pages.yml")
            save(path, state)
            publish(path, state, current)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Release stopped: {error}\n")


if __name__ == "__main__":
    main()
