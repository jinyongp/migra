"""Exercise release orchestration without publishing anything."""

import hashlib
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from zipfile import ZIP_DEFLATED, ZipFile

import release


SOURCE = "a" * 40
OTHER = "b" * 40
TAG = "v0.1.0"


def run(workflow, branch, *, source=SOURCE, run_id=12, request="original"):
    return {
        "id": run_id,
        "head_sha": source,
        "head_branch": branch,
        "head_repository": {"full_name": release.REPOSITORY},
        "path": f".github/workflows/{workflow}.yml",
        "event": "workflow_dispatch",
        "display_title": f"migra-{workflow}-{request}",
        "status": "completed",
        "conclusion": "success",
    }


def installer_release(tag, files, *, prerelease=False):
    return {"tag_name": tag, "draft": False, "prerelease": prerelease, "assets": [
        {"name": name, "state": "uploaded", "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        for name, data in files.items()
    ]}


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))

    def test_first_promotion_pushes_both_refs_without_forcing_or_tagging(self):
        desired = {f"refs/heads/{name}": SOURCE for name in ("develop", "main")}
        with patch.object(release, "remote_refs", side_effect=[{"refs/heads/develop": OTHER}, desired]), \
                patch.object(release, "git") as git:
            release.promote(SOURCE)
        git.assert_called_once_with("push", "--atomic", "--no-follow-tags", "--recurse-submodules=no", "origin",
                                    f"{SOURCE}:refs/heads/develop", f"{SOURCE}:refs/heads/main")

    def test_release_run_must_match_its_source_branch_and_request(self):
        record = {"run": 12, "source": SOURCE, "request": "original"}
        for response in (run("release", "develop"), run("release", "main", source=OTHER),
                         run("verify", "main"), run("release", "main", request="different")):
            with self.subTest(response=response), patch.object(release, "github", return_value=response):
                with self.assertRaisesRegex(ValueError, "identity changed"):
                    release.wait("release", "main", record)

    def test_wait_tolerates_the_initial_unrendered_request_title(self):
        record = {"run": 12, "source": SOURCE, "request": "original"}
        completed = run("release", "main")
        pending = {**completed, "status": "in_progress", "conclusion": None,
                   "display_title": "Prepare a Releaseway release"}
        with patch.object(release, "github", side_effect=[pending, completed]), \
                patch.object(release.time, "sleep") as sleep:
            self.assertEqual(release.wait("release", "main", record), 12)
        sleep.assert_called_once_with(5)

    def test_wait_tolerates_a_missing_run_only_until_it_was_seen(self):
        record = {"run": 12, "source": SOURCE, "request": "original"}
        completed = run("homebrew", "main")
        pending = {**completed, "status": "in_progress", "conclusion": None}
        missing = release.subprocess.CalledProcessError(1, "gh")
        with patch.object(release, "github", side_effect=[missing, completed]), \
                patch.object(release.time, "sleep") as sleep:
            self.assertEqual(release.wait("homebrew", "main", record), 12)
        sleep.assert_called_once_with(5)
        with patch.object(release, "github", side_effect=[pending, missing]), \
                patch.object(release.time, "sleep"):
            with self.assertRaises(release.subprocess.CalledProcessError):
                release.wait("homebrew", "main", record)

    def test_wait_rejects_a_request_title_change_after_initial_verification(self):
        record = {"run": 12, "source": SOURCE, "request": "original"}
        pending = {**run("release", "main"), "status": "in_progress", "conclusion": None}
        wrong = {**pending, "display_title": "migra-release-different"}
        with patch.object(release, "github", side_effect=[pending, wrong]), \
                patch.object(release.time, "sleep"):
            with self.assertRaisesRegex(ValueError, "request identity changed"):
                release.wait("release", "main", record)

    def test_homebrew_retry_reruns_every_native_validation_job(self):
        record = {"run": 12, "source": SOURCE, "request": "original"}
        failed = {**run("homebrew", "main"), "conclusion": "failure", "run_attempt": 1}
        with patch.object(release, "github", return_value=failed), \
                patch.object(release, "command") as command, \
                patch.object(release, "wait_for_retry", return_value=12) as resumed:
            self.assertEqual(release.wait("homebrew", "main", record, resume=True), 12)
        command.assert_called_once_with("gh", "run", "rerun", "12", "--repo", release.REPOSITORY)
        resumed.assert_called_once_with("homebrew", "main", record, 1,
                                       f"https://github.com/{release.REPOSITORY}/actions/runs/12")

    def test_saved_dispatch_recovers_the_existing_run_without_posting_again(self):
        state = {"release": {"request": "original", "source": SOURCE}}
        runs = [run("release", "main", run_id=11, request="different"), run("release", "main")]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            with patch.object(release, "matching_runs", return_value=runs), \
                    patch.object(release.subprocess, "run") as post:
                resolved = release.dispatch(path, state, "release", "main", SOURCE, {})
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["release"], resolved)
        self.assertEqual(resolved["run"], 12)
        post.assert_not_called()

    def test_pages_recovery_keeps_the_original_published_tag(self):
        state = {"source": SOURCE, "tag": TAG, "release": {"run": 3},
                 "pages": {"source": OTHER, "run": 4}}
        scripts = {"install.sh": "sha256:" + "c" * 64, "install.ps1": "sha256:" + "d" * 64}
        with TemporaryDirectory() as directory, \
                patch.object(release, "promote") as promote, \
                patch.object(release, "verify", return_value=2), \
                patch.object(release, "source_tag", return_value=TAG), \
                patch.object(release, "published_assets", return_value=scripts), \
                patch.object(release, "require_main"), \
                patch.object(release, "remote_refs", return_value={"refs/heads/develop": OTHER}), \
                patch.object(release, "dispatch", return_value=state["pages"]) as dispatch, \
                patch.object(release, "wait", return_value=4), \
                patch.object(release, "install_urls") as install:
            path = Path(directory) / "state.json"
            release.publish(path, state, OTHER)
            self.assertTrue(json.loads(path.read_text(encoding="utf-8"))["complete"])
            dispatch.assert_called_once_with(path, state, "pages", "develop", OTHER,
                                             {"tag": TAG, "publish": "true"})
            install.assert_called_once_with(TAG, scripts)
        promote.assert_not_called()

    def test_failed_pages_dispatch_can_use_updated_develop(self):
        previous = {"source": SOURCE, "run": 12, "request": "original"}
        for status, conclusion in (("completed", "failure"), ("completed", "success"),
                                   ("in_progress", None)):
            with self.subTest(status=status, conclusion=conclusion):
                state = {"source": SOURCE, "tag": TAG, "pages": previous, "homebrew": {"run": 4}}
                response = {**run("pages", "develop"), "status": status, "conclusion": conclusion}
                with patch.object(release, "remote_refs", return_value={"refs/heads/develop": OTHER}), \
                        patch.object(release, "github", return_value=response):
                    selected = release.pages_source(state)
                self.assertEqual(selected, OTHER if conclusion == "failure" else SOURCE)
                self.assertEqual(state.get("pages"), None if conclusion == "failure" else previous)
                self.assertEqual(state["source"], SOURCE)
                self.assertEqual(state["tag"], TAG)
                self.assertEqual(state["homebrew"], {"run": 4})

    def test_pages_reuses_verified_archive_members_and_only_downloads_missing_files(self):
        names = ("install.sh", "install.ps1", "update.json")
        previous = {name: f"v0.3.0 {name}".encode() for name in names}
        current = {name: f"v0.3.1 {name}".encode() for name in names}
        versioned = {f"{tag}/{name}": data for tag, files in (("v0.3.0", previous), ("v0.3.1", current))
                     for name, data in files.items()}
        inventory = [[installer_release("v0.3.1", current)], [
            installer_release("v0.3.0", previous),
            installer_release("v0.2.1", {"install.sh": b"legacy", "install.ps1": b"legacy"}),
        ]]
        base = f"https://github.com/{release.REPOSITORY}/releases/download"
        archive_url = f"{release.SITE}/installer-assets.zip"
        for damaged in (None, "install.sh"):
            with self.subTest(damaged=damaged), TemporaryDirectory() as directory:
                root = Path(directory)
                args = SimpleNamespace(inventory=root / "releases.json", repository=release.REPOSITORY,
                                       site=release.SITE, alias="0.3.1", output=root / "site")
                args.inventory.write_text(json.dumps(inventory), encoding="utf-8")
                prior = BytesIO()
                with ZipFile(prior, "w", compression=ZIP_DEFLATED) as archive:
                    for name, data in previous.items():
                        archive.writestr(f"v0.3.0/{name}", b"x" * len(data) if name == damaged else data)
                fetched = {archive_url: prior.getvalue(), **{f"{base}/v0.3.1/{name}": data for name, data in current.items()}}
                if damaged:
                    fetched[f"{base}/v0.3.0/{damaged}"] = previous[damaged]
                fetch = Mock(side_effect=lambda url, _: fetched[url])
                release.PUBLICATION["prepare_pages"](args, fetch=fetch)

                self.assertCountEqual([call.args[0] for call in fetch.call_args_list], fetched.keys())
                self.assertFalse((args.output / "v0.2.1").exists())
                for name, data in current.items():
                    self.assertEqual((args.output / name).read_bytes(), data)
                with ZipFile(args.output / "installer-assets.zip") as archive:
                    self.assertCountEqual(archive.namelist(), versioned.keys())
                    for path, data in versioned.items():
                        self.assertEqual((args.output / path).read_bytes(), data)
                        self.assertEqual(archive.read(path), data)

    def test_pages_rejects_prerelease_aliases(self):
        files = {"install.sh": b"unix", "install.ps1": b"windows", "update.json": b"index"}
        candidate = installer_release("v0.3.1-rc.0", files, prerelease=True)
        with self.assertRaisesRegex(ValueError, "approved alias must be a stable release"):
            release.PUBLICATION["pages_releases"]([[candidate]], candidate["tag_name"])

    def test_already_published_tag_resumes_homebrew_by_itself(self):
        state = {"source": SOURCE, "tag": TAG, "release": {"run": 3},
                 "pages": {"source": SOURCE, "run": 4}, "homebrew": {"run": 5}}
        installers = {name: "sha256:" + "c" * 64 for name in release.INSTALLERS}
        homebrew = {name: "sha256:" + "d" * 64 for name in release.HOMEBREW_ASSETS}
        with TemporaryDirectory() as directory, \
                patch.object(release, "promote") as promote, \
                patch.object(release, "verify", return_value=2), \
                patch.object(release, "source_tag", return_value=TAG), \
                patch.object(release, "published_assets", return_value=installers | homebrew), \
                patch.object(release, "require_main"), \
                patch.object(release, "remote_refs", return_value={"refs/heads/develop": SOURCE}), \
                patch.object(release, "dispatch", side_effect=lambda _, state, name, *args: state[name]) as dispatch, \
                patch.object(release, "wait", side_effect=[4, ValueError("Homebrew validation failed"), 4, 5]) as wait, \
                patch.object(release, "install_urls") as install, \
                patch.object(release, "verify_tap") as tap:
            path = Path(directory) / "state.json"
            with self.assertRaisesRegex(ValueError, "Homebrew validation failed"):
                release.publish(path, state, SOURCE)
            self.assertNotIn("complete", json.loads(path.read_text(encoding="utf-8")))
            tap.assert_not_called()
            release.publish(path, state, SOURCE)
            self.assertTrue(json.loads(path.read_text(encoding="utf-8"))["complete"])
        self.assertEqual([call.args[2] for call in dispatch.call_args_list], ["pages", "homebrew"] * 2)
        dispatch.assert_any_call(path, state, "homebrew", "main", SOURCE, {"tag": TAG})
        wait.assert_any_call("homebrew", "main", state["homebrew"], resume=True)
        self.assertEqual([call.args for call in install.call_args_list], [(TAG, installers)] * 2)
        tap.assert_called_once_with(TAG, SOURCE, homebrew)
        promote.assert_not_called()

    def test_published_distribution_requires_all_six_targets(self):
        for targets in (release.TARGETS, release.TARGETS[:-1]):
            with self.subTest(targets=targets):
                distribution = json.dumps({"commit": SOURCE, "version": TAG[1:], "targets": targets}).encode()
                files = {"distribution.json": distribution, "install.sh": b"unix", "install.ps1": b"windows"}
                for target in targets:
                    files.update({name: name.encode() for name in (f"{target}-bundle.json", f"migra-{target}.tar",
                                                                  f"migra-install-{target}", f"{target}.sbom.json")})
                files["SHA256SUMS"] = "".join(f"{hashlib.sha256(body).hexdigest()}  {name}\n"
                                            for name, body in files.items()).encode()
                assets = [{"name": name, "digest": f"sha256:{hashlib.sha256(body).hexdigest()}", "state": "uploaded"}
                          for name, body in files.items()]
                details = {"tag_name": TAG, "immutable": True, "draft": False, "prerelease": False, "assets": assets}
                with patch.object(release, "github", return_value=details), \
                        patch.object(release, "download", side_effect=lambda url: files[url.split("/")[-1]]):
                    if targets == release.TARGETS:
                        self.assertEqual(set(release.published_assets(TAG, SOURCE)), files.keys() - {"SHA256SUMS"})
                    else:
                        with self.assertRaisesRegex(ValueError, "six targets"):
                            release.published_assets(TAG, SOURCE)

    def test_public_installer_digests_match_on_both_urls(self):
        checksums = {name: f"sha256:{hashlib.sha256(name.encode()).hexdigest()}" for name in release.INSTALLERS}
        with patch.object(release, "download", side_effect=lambda url: url.split("/")[-1].encode()) as get:
            release.install_urls(TAG, checksums)
        self.assertEqual({args[0] for args, _ in get.call_args_list}, {
            f"{release.SITE}/{prefix}{name}" for prefix in ("", f"{TAG}/") for name in release.INSTALLERS
        })

    def test_public_tap_matches_exact_source_urls_and_checksums(self):
        base = f"https://github.com/{release.REPOSITORY}/releases/download/{TAG}"
        assets = {name: "sha256:" + str(index) * 64 for index, name in enumerate(sorted(release.HOMEBREW_ASSETS))}
        formula = f"# releaseway-version: {TAG[1:]}\n# releaseway-source-commit: {SOURCE}\n" + "".join(
            f'      url "{base}/{name}"\n      sha256 "{digest[7:]}"\n' for name, digest in assets.items())
        with patch.object(release, "github", return_value={"object": {"sha": OTHER}}), \
                patch.object(release, "download", return_value=formula.encode()) as get:
            release.verify_tap(TAG, SOURCE, assets)
            get.assert_called_once_with(f"https://raw.githubusercontent.com/{release.TAP}/{OTHER}/Formula/migra.rb")
            for invalid in (formula.replace(SOURCE, OTHER), formula.replace("1" * 64, "2" * 64)):
                get.return_value = invalid.encode()
                with self.assertRaisesRegex(ValueError, "public Homebrew Formula"):
                    release.verify_tap(TAG, SOURCE, assets)


if __name__ == "__main__":
    unittest.main()
