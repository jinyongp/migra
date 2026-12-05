"""Exercise release orchestration without publishing anything."""

import hashlib
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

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

    def test_wait_rejects_a_request_title_change_after_initial_verification(self):
        record = {"run": 12, "source": SOURCE, "request": "original"}
        pending = {**run("release", "main"), "status": "in_progress", "conclusion": None}
        wrong = {**pending, "display_title": "migra-release-different"}
        with patch.object(release, "github", side_effect=[pending, wrong]), \
                patch.object(release.time, "sleep"):
            with self.assertRaisesRegex(ValueError, "request identity changed"):
                release.wait("release", "main", record)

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
                details = {"tag_name": TAG, "draft": False, "prerelease": False, "assets": assets}
                with patch.object(release, "github", return_value=details), \
                        patch.object(release, "download", side_effect=lambda url: files[url.split("/")[-1]]):
                    if targets == release.TARGETS:
                        self.assertEqual(set(release.published_assets(TAG, SOURCE)), set(release.INSTALLERS))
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


if __name__ == "__main__":
    unittest.main()
