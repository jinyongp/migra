#!/usr/bin/env python3
"""Exercise a packaged update from a published Linux CLI."""
import argparse
from contextlib import closing
from datetime import datetime
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import time
from urllib.request import urlopen


DOWNLOADS = "https://github.com/jinyongp/migra/releases/download"
TARGET = "x86_64-unknown-linux-gnu"
# Each published release: the digest of its bundle descriptor and of its executable.
RELEASES = {
    "0.2.1": ("sha256:c83b68df9010a5aebba070caf1fd4f91ebbe592d97d690e4cd4bbd2e89423942",
              "sha256:b028bb37e15c236a19fd5fdd3c4133b103f4b3dbcad9c31e4af5c3930addb3c7"),
    "0.3.0": ("sha256:61548690afaa0f535d4b569241398d05e7de6da56965742b2781ac107c915b7f",
              "sha256:c2b11c9f5ed367d29b77664a088afa4461589c4f0ad26ca4aa4d1986595d0f98"),
    "0.4.0": ("sha256:4f63f81f2c559bdca233feaa42026b1c0f7aed82468539bdaee06502e7f8d2bc",
              "sha256:a0f2258160b3c9f6048864043615d8ce7f3dc7355b2f41916bb1fd37b3fb4dd9"),
    "0.5.0": ("sha256:048063b71e9bfa857a772bab98752f6f73a906c25a78486c1ab631800caa653d",
              "sha256:610948471b7c35d7d7352473531e05822b633a7484eee73fc26759819fcb7c52"),
}
BUNDLE_PIN, RELEASED_IMAGE = RELEASES["0.2.1"]
PROJECT, SCOPE, GRAPH = "upgrade-fixture", "database", "migration-graph"
CHANGE = """kind = "migra.change"
dsl_version = 1
change_id = "verify_update"
resources = [{ name = "database", kind = "sql_database" }]
inputs = []
obligations = []
[[steps]]
id = "first"
kind = "invoke"
needs = []
[steps.operation]
type = "sqlite.schema.transactional"
version = 1
resource = "database"
effects = []
transaction = "required"
completion = "effect_receipt"
recovery = { strategy = "transaction_receipt", receipt_schema = "migra.plan_run_receipt" }
payload = { file = "payload.json", bindings = {} }
"""


def digest(path):
    with path.open("rb") as source:
        return "sha256:" + file_digest(source, "sha256").hexdigest()


def run(command, env, cwd, expected=0):
    completed = subprocess.run(command, env=env, cwd=cwd, capture_output=True, timeout=180)
    if (completed.returncode == 0 if expected is None else completed.returncode != expected):
        try:
            output = json.loads(completed.stdout)
            detail = [(item["code"], item.get("message"), item.get("parameters"))
                      for item in output.get("diagnostics", [])]
        except (ValueError, AttributeError):
            detail = completed.stdout.decode(errors="replace")[-1800:]
        raise AssertionError((command, completed.returncode, detail, completed.stderr.decode(errors="replace")[-1000:]))
    return completed.stdout


def write(path, value):
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, separators=(",", ":"), sort_keys=True)
    path.chmod(0o600)


def stage_old(directory, source, version="0.2.1"):
    def copy(public_name, name):
        path = directory / name
        if source:
            local = source / public_name
            shutil.copyfile(local if local.exists() else source / name, path)
        else:
            with urlopen(f"{DOWNLOADS}/v{version}/{public_name}", timeout=60) as response, path.open("xb") as output:
                shutil.copyfileobj(response, output)
        path.chmod(0o600)
    copy(f"{TARGET}-bundle.json", "bundle.json")
    descriptor = directory / "bundle.json"
    assert digest(descriptor) == RELEASES[version][0]
    for asset in json.loads(descriptor.read_bytes())["assets"]:
        copy(asset["path"], asset["path"])
        assert digest(directory / asset["path"]) == asset["blob"]["digest"]
    binary = directory / f"migra-install-{TARGET}"
    binary.chmod(0o700)
    return binary


def sql(path, query, args=()):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as database:
        return database.execute(query, args).fetchall()


def file_key(path):
    timestamp, offset = subprocess.check_output(["stat", "-c", "%w", path], text=True).strip().rsplit(" ", 1)
    seconds, nanos = timestamp.split(".")
    stat = path.stat()
    t = int(datetime.fromisoformat(seconds + offset).timestamp())
    return dict(kind="posix", device=stat.st_dev, inode=stat.st_ino, birthtime_ns=t * 10**9 + int(nanos))


def legacy_lock(cli, project, version="0.2.1"):
    cli("init", "--project-id", PROJECT)
    lock = cli("lock", "check", "--cli", expected=5)
    cli("lock", "update", "--cli", version, "--if-revision", lock["lock_revision"])
    return project / "migra.lock.json"


class SqliteFile:
    """How the project and the connection policies name the database."""
    adapter, profile = "migra.sqlite", "sqlite-local-v1"
    connection = """endpoint = { kind = "local_database", path = "target.sqlite", profile_ref = "sqlite-local-v1" }
credential = { kind = "none" }"""

    @staticmethod
    def access(database):
        return "--root", database.parent


def legacy_project(cli, project, state, data_directory, lock, kind=SqliteFile, by_hand=True):
    (project / "migra.toml").write_text(f"""kind = "migra.project"
project_id = "{PROJECT}"
store_ref = "local"
sources = [{{ id = "draft", file = "change.toml" }}]
graphs = [{{ id = "{GRAPH}", source_refs = ["draft"] }}]
environments = []
[[scopes]]
id = "{SCOPE}"
adapter = "{kind.adapter}"
selector = {{ type = "sqlite.database", version = 1, payload = {{ file = "database.json", bindings = {{}} }} }}
[[connections]]
id = "sqlite"
adapter = "{kind.adapter}"
{kind.connection}
""", encoding="utf-8")
    write(project / "database.json", {})
    database = data_directory / "target.sqlite"
    database.touch(mode=0o600)
    selection = register_database(cli, state, database, lock, kind, by_hand=by_hand)
    inspected = cli("inspect", "--target", selection["target"], "--scope", SCOPE, "--graph", GRAPH)
    baseline = plan(cli, project, selection, "legacy-baseline", dict(
        type="baseline", state=inspected["observation_ref"],
        management_scope=inspected["selection"]["selection"]["resolved_extent"], initialize_authority=True,
    ))
    assert cli("apply", "--plan", baseline, "--request-id", "legacy-initialize")["run"]["status"] == "succeeded"
    (project / "change.toml").write_text(CHANGE, encoding="utf-8")
    write(project / "payload.json", dict(kind="create_table", table="legacy_table",
                                        columns=[dict(name="id", type="integer")], primary_key="id"))
    draft = cli("change", "new", "--name", "Verify update", "--source-file", "change.toml")["resource"]["id"]
    return database, selection, draft


def register_database(cli, state, database, lock, kind=SqliteFile, request="legacy-target", by_hand=True):
    """What each Migra home needs to use the database: a target and its connection policy.

    Releases up to 0.5.0 have no `target authorize`, so their policy is written by hand.
    """
    target = cli("target", "register", request, "--adapter", kind.adapter,
                 "--connection-ref", "sqlite", "--scope-ref", SCOPE, "--request-id", request)["resource"]
    selection = dict(target=target["id"], scope=SCOPE, graph=GRAPH)
    if not by_hand:
        cli("target", "authorize", "--target", target["id"], "--scope", SCOPE, "--graph", GRAPH,
            *kind.access(database), "--allow-initialize", "--allow-apply")
        return selection
    [profile] = [profile for profile in json.loads(lock.read_bytes())["profiles"]
                 if profile["profile_id"] == kind.profile]
    [catalog] = state.glob("project-*.sqlite")
    [(record,)] = sql(catalog, """
        SELECT record FROM catalog_rows
        WHERE json_extract(CAST(record AS TEXT), '$.revision') = ?
          AND json_extract(CAST(record AS TEXT), '$.body.payload.kind') = 'migra.target_record'
    """, (target["revision"],))
    binding = json.loads(record)["body"]["payload"]
    data = json.dumps(dict(project=PROJECT, target=target["id"], scope=SCOPE),
                      sort_keys=True, separators=(",", ":")).encode()
    key = sha256(b"migra/connection-policy-path/1/jcs-rfc8785-v1\0" + data).hexdigest()
    connection = state / "connection-policies"
    connection.mkdir(mode=0o700, exist_ok=True)
    policy = connection / key
    policy.mkdir(mode=0o700)
    write(policy / "atomic-policy.json", dict(
        format_revision=1, profile=profile, target_binding=binding, target_revision=target["revision"],
        graph_id=GRAPH, incarnation="upgrade-generation", valid_until="2099-01-01T00:00:00Z",
        initialize=True, write=True,
        endpoint=dict(kind="sqlite", root=str(database.parent), file=file_key(database)),
    ))
    return selection


def plan(cli, project, selection, request, intent):
    name = f"{request}.json"
    write(project / name, dict(api_version=1, command=["plan", "create"], request_id=request,
                               body=dict(intent=intent, selection=dict(type="scalar", selection=selection))))
    return cli("plan", "create", "--input", name)["plan"]["id"]


def forward(cli, project, selection, draft, request):
    revision = cli("change", "show", draft)["revision"]
    candidate = cli("change", "build", draft, "--if-revision", revision,
                    "--request-id", f"{request}-build")["candidate"]
    return plan(cli, project, selection, request, dict(type="forward", to=dict(type="exact", artifact=candidate)))


def add_column(cli, project, selection, draft, name):
    (project / "payload.json").write_text(json.dumps(dict(
        kind="add_nullable_column", table="legacy_table", column=dict(name=name, type="text"),
    )), encoding="utf-8")
    return forward(cli, project, selection, draft, f"{name}-plan")


def move_lock(cli, project, selection, draft, assets):
    # Moving the lock keeps every pin of the published release, adds the new
    # profiles and leaves the project usable.
    lock = project / "migra.lock.json"
    published = json.loads(lock.read_bytes())
    version = json.loads((assets / "update.json").read_bytes())["version"]
    cli("lock", "update", "--cli", version, "--if-revision", cli("lock", "check", "--cli")["lock_revision"])
    moved = json.loads(lock.read_bytes())
    assert all(profile in moved["profiles"] for profile in published["profiles"])
    assert all(document in moved["schemas"]["documents"] for document in published["schemas"]["documents"])
    assert {profile["profile_id"] for profile in moved["profiles"]} >= {
        "sqlite-local-v2", "d1-rest-v2", "postgres-tcp-v1"}
    after = add_column(cli, project, selection, draft, "after_lock")
    assert cli("apply", "--plan", after, "--request-id", "moved-apply")["run"]["status"] == "succeeded"


def interrupt_after_commit(gdb, binary, plan_id, env, project):
    # The published ELF retains function symbols. Stop before the first poll
    # that settles the result into the project catalog, after adapter dispatch.
    symbols = subprocess.check_output(["nm", "--defined-only", binary], text=True).splitlines()
    matches = [line.split()[-1] for line in symbols if "atomic_target3run6settle" in line
               and len(line.split()) == 3 and line.split()[1] == "t"
               and "drop_glue" not in line and "drop_in_place" not in line]
    assert len(matches) == 1, matches
    output = run([gdb, "--batch", "-nx",
                  "-ex", "set auto-load off", "-ex", "set startup-with-shell off",
                  "-ex", "set disable-randomization off", "-ex", "set confirm off",
                  "-ex", f"break {matches[0]}", "-ex", "run", "-ex", "kill",
                  "--args", binary, "apply", "--plan", plan_id, "--request-id", "legacy-apply",
                  "--output", "json"], env, project)
    assert b"hit Breakpoint" in output or b"Breakpoint 1," in output, output[-1500:]


def kill_after_commit(command, database, env, project):
    # The change is in the target before the project catalog has the result.
    before = target_commits(database)
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          env=env, cwd=project) as process:
        while target_commits(database) == before:
            assert process.poll() is None, "The apply ended without a change in the target."
            time.sleep(0.005)
        process.kill()


def target_commits(database):
    return sql(database, """
        SELECT id FROM _migra_run
        WHERE json_extract(result, '$.status') = 'committed' ORDER BY id
    """)


def runtime_image(state, run_summary):
    reference = run_summary["original_runtime"]
    for path in (state / "objects").glob("object-*/payload"):
        if path.stat().st_size != int(reference["byte_length"]):
            continue
        data = path.read_bytes()
        digest = "sha256:" + sha256(b"migra/runtime_closure/1/jcs-rfc8785-v1\0" + data).hexdigest()
        if digest == reference["digest"]:
            return json.loads(data)["requirement"]["executable_digest"]
    raise AssertionError("The original execution runtime closure is missing")


def retain_legacy_schema(candidate, old_assets, directory, env, project):
    # v0.2.1 cached its verified schema bundle without making it available to
    # plan publication. Repair only this installation-owned asset before using
    # the published executable to create the fixture's plans and run.
    with tarfile.open(candidate / f"migra-{TARGET}.tar") as archive:
        with archive.extractfile("migra") as executable, (directory / "candidate").open("xb") as output:
            shutil.copyfileobj(executable, output)
    binary = directory / "candidate"
    binary.chmod(0o700)
    old_bundle = json.loads((old_assets / "bundle.json").read_bytes())
    old_offer = old_assets / "update.json"
    write(old_offer, dict(format_revision=1, product="migra", version="0.2.1",
                          commit=old_bundle["release_manifest"]["source"]["commit"],
                          manifest=old_bundle["manifest_ref"],
                          targets={TARGET: dict(digest=BUNDLE_PIN,
                                                byte_length=str((old_assets / "bundle.json").stat().st_size))}))
    result = run([binary, "update", "--assets-dir", old_assets,
                  "--update-sha256", digest(old_offer), "--output", "json"], env, project)
    assert not json.loads(result)["data"]["changed"]


def interrupted_update(args, directory):
    user = directory / "fresh-user"
    project = directory / "fresh-project"
    incoming = directory / "next"
    for path in (user, project, incoming):
        path.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(user))
    run(["sh", args.candidate / "install.sh", "--activate", "--assets-dir", args.candidate], env, project)
    binary = user / ".local/bin/migra"
    run([binary, "init", "--project-id", "future-catalog"], env, project)
    old_link = binary.readlink()
    descriptor = f"{TARGET}-bundle.json"
    for asset in [descriptor, *[entry["path"] for entry in json.loads(
            (args.next / descriptor).read_bytes())["assets"]]]:
        shutil.copyfile(args.next / asset, incoming / asset)
        (incoming / asset).chmod(0o600)
    installer = incoming / f"migra-install-{TARGET}"
    installer.chmod(0o700)
    [symbol] = [line.split()[-1] for line in subprocess.check_output(
        ["nm", "--defined-only", installer], text=True).splitlines()
        if "ManagedExecutableLink7publish" in line and len(line.split()) == 3 and line.split()[1] == "T"]
    run([args.gdb, "--batch", "-nx",
         "-ex", "set auto-load off", "-ex", "set startup-with-shell off",
         "-ex", "set disable-randomization off", "-ex", "set confirm off",
         "-ex", f"break {symbol}", "-ex", "run", "-ex", "finish", "-ex", "kill",
         "--args", installer, "install", "--update", "--bundle", incoming / descriptor,
         "--bundle-sha256", digest(incoming / descriptor), "--no-input"], env, project)
    assert binary.readlink() != old_link
    args_update = [binary, "update", "--assets-dir", args.next,
                   "--update-sha256", digest(args.next / "update.json"), "--output", "json"]
    first = json.loads(run(args_update, env, project))["data"]
    assert first["changed"]
    assert not json.loads(run(args_update, env, project))["data"]["changed"]
    run([binary, "target", "list", "--output", "json"], env, project)
    print("A newly created catalog reopened after recovering an interrupted default selection.")


def upgrade_stock_installation(args, directory, installer, old_assets):
    user, project, data = (directory / name for name in ("stock-user", "stock-project", "stock-data"))
    for path in (user, project, data):
        path.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(user))
    run([installer, "install", "--bundle", old_assets / "bundle.json",
         "--bundle-sha256", BUNDLE_PIN, "--activate"], env, project)
    binary = user / ".local/bin/migra"

    def cli(*arguments, expected=0):
        return json.loads(run([binary, *arguments, "--no-input", "--output", "json"],
                              env, project, expected))["data"]

    lock = legacy_lock(cli, project)
    original = lock.read_bytes()
    run(["sh", args.candidate / "install.sh", "--update", "--assets-dir", args.candidate], env, project)
    database, selection, draft = legacy_project(cli, project, user / ".migra", data, lock)
    plan_id = forward(cli, project, selection, draft, "stock-plan")
    applied = cli("apply", "--plan", plan_id, "--request-id", "stock-apply")
    assert applied["run"]["status"] == "succeeded" and len(target_commits(database)) == 1
    assert lock.read_bytes() == original
    print("A stock v0.2.1 installation created and applied a new plan after one update.")


def homebrew_journey(assets, directory):
    user, project, data, prefix = (directory / name for name in ("user", "project", "data", "prefix"))
    package = prefix / "libexec/migra-release"
    for path in (user, project, data, prefix / "bin", package):
        path.mkdir(mode=0o700, parents=True)
    # Match the Formula layout in a regular user process. Homebrew's test
    # sandbox can deny opening /, which native project discovery uses.
    with tarfile.open(assets / f"migra-homebrew-{TARGET}.tar.gz") as archive:
        archive.extractall(package, filter="data")
    with tarfile.open(package / f"migra-{TARGET}.tar") as archive:
        archive.extract("migra", package.parent, filter="data")
    binary = prefix / "bin/migra"
    binary.symlink_to("../libexec/migra")
    env = dict(os.environ, HOME=str(user))
    version = json.loads((package / "bundle.json").read_bytes())["release_manifest"]["version"]

    def cli(*arguments, expected=0):
        return json.loads(run([binary, *arguments, "--no-input", "--output", "json"],
                              env, project, expected))["data"]

    cli("init", "--project-id", PROJECT)
    check = cli("lock", "check", "--cli", expected=5)
    cli("lock", "update", "--cli", version, "--if-revision", check["lock_revision"])
    lock = project / "migra.lock.json"
    original = lock.read_bytes()
    state = user / ".migra"
    cache = state / "release-cache" / version
    pin = state / "release-pins" / version
    cache.rename(directory / "retained-package")
    pin.rename(directory / "retained-pin")
    cli("lock", "check", "--cli")
    assert lock.read_bytes() == original and not cache.exists() and not pin.exists()
    database, selection, draft = legacy_project(cli, project, state, data, lock)
    plan_id = forward(cli, project, selection, draft, "brew-plan")
    applied = cli("apply", "--plan", plan_id, "--request-id", "brew-apply")
    assert applied["run"]["status"] == "succeeded" and len(target_commits(database)) == 1
    assert sql(database, "SELECT name FROM sqlite_schema WHERE type = 'table' AND name = 'legacy_table'") == [("legacy_table",)]
    assert lock.read_bytes() == original
    assert not (user / ".local/bin/migra").exists()
    assert not (user / ".local/share/migra/installations").exists()
    assert not any((user / ".migra").rglob("migra"))
    update = subprocess.run([binary, "update", "--no-input"], env=env, cwd=project,
                            capture_output=True, timeout=30)
    assert update.returncode == 2 and b"brew upgrade jinyongp/tap/migra" in update.stderr, update
    print("Homebrew package created and applied a SQLite plan without a second CLI installation.")


def journey(args, directory):
    user = directory / "user"
    project = directory / "project"
    data_directory = directory / "data"
    old_assets = directory / "old"
    for path in (user, project, data_directory, old_assets):
        path.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(user))
    installer = stage_old(old_assets, args.old_assets)
    run([installer, "install", "--bundle", old_assets / "bundle.json",
         "--bundle-sha256", BUNDLE_PIN, "--activate", "--no-input"], env, project)
    binary = user / ".local/bin/migra"
    state = user / ".migra"

    def cli(*arguments, expected=0):
        return json.loads(run([binary, *arguments, "--no-input", "--output", "json"],
                              env, project, expected))["data"]

    assert cli("version")["executable_digest"] == RELEASED_IMAGE
    candidate = args.candidate
    retain_legacy_schema(candidate, old_assets, directory, env, project)
    assert cli("version")["executable_digest"] == RELEASED_IMAGE
    lock = legacy_lock(cli, project)
    database, selection, draft = legacy_project(cli, project, state, data_directory, lock)
    run(["git", "init", "-q", "--template="], env, project)
    run(["git", "add", "migra.lock.json"], env, project)
    old_plan = forward(cli, project, selection, draft, "legacy-plan")
    lock_bytes = lock.read_bytes()
    interrupt_after_commit(args.gdb, binary.resolve(), old_plan, env, project)
    request = cli("request", "show", "legacy-apply")
    registered = cli("request", "show", "legacy-target")
    original = cli("run", "show", request["run_id"])["run"]
    assert original["status"] == "unknown"
    assert runtime_image(state, original) == RELEASED_IMAGE
    assert len(commits := target_commits(database)) == 1

    run(["sh", candidate / "install.sh", "--update", "--assets-dir", candidate], env, project)
    descriptor = json.loads((candidate / f"{TARGET}-bundle.json").read_bytes())
    [platform] = [item for item in descriptor["release_manifest"]["platforms"] if item["target"] == TARGET]
    candidate_image = next(item["blob"]["digest"] for item in platform["members"]
                           if item["path"] == platform["executable_member"])
    assert cli("version")["executable_digest"] == candidate_image != RELEASED_IMAGE
    assert lock.read_bytes() == lock_bytes
    cli("lock", "check", "--cli")
    assert cli("request", "show", "legacy-target") | dict(observed_at=registered["observed_at"]) == registered
    recovered = cli("run", "reconcile", request["run_id"])
    assert recovered["run"]["status"] == "succeeded", recovered
    assert recovered["run"]["id"] == original["id"]
    assert recovered["run"]["original_runtime"] == original["original_runtime"]
    assert recovered["receipt_ref"] == cli("apply", "--plan", old_plan, "--request-id", "legacy-apply")["receipt_ref"]
    assert target_commits(database) == commits

    new_plan = add_column(cli, project, selection, draft, "after_update")
    applied = cli("apply", "--plan", new_plan, "--request-id", "upgraded-apply")
    assert applied["run"]["status"] == "succeeded" and len(target_commits(database)) == 2
    assert runtime_image(state, applied["run"]) == candidate_image
    assert [name[0] for name in sql(database, "SELECT name FROM pragma_table_info('legacy_table')")] == ["id", "after_update"]
    assert lock.read_bytes() == lock_bytes
    run(["git", "diff", "--exit-code", "--", "migra.lock.json"], env, project)
    assert not cli("update", "--assets-dir", candidate,
                   "--update-sha256", digest(candidate / "update.json"))["changed"]
    cli("update", "--assets-dir", candidate, "--update-sha256", "sha256:" + "0" * 64, expected=None)
    assert cli("version")["executable_digest"] == candidate_image
    if args.next:
        values = ("update", "--assets-dir", args.next, "--update-sha256", digest(args.next / "update.json"))
        command = [binary, *values, "--no-input", "--output", "json"]
        with subprocess.Popen(command, stdout=subprocess.DEVNULL, env=env, cwd=project) as first:
            second = subprocess.run(command, env=env, cwd=project, capture_output=True, timeout=180)
            first.wait(timeout=180)
        assert 0 in (first.returncode, second.returncode), second.stdout[-1800:]
        assert first.returncode in (0, 4, 8) and second.returncode in (0, 4, 8), second.stdout[-1800:]
        stable = cli(*values)
        assert not stable["changed"] and stable["executable_digest"] != candidate_image
        assert cli("version")["executable_digest"] == stable["executable_digest"]
        assert lock.read_bytes() == lock_bytes
    move_lock(cli, project, selection, draft, args.next or candidate)
    lock_bytes = lock.read_bytes()
    installed_link = binary.readlink()
    with closing(sqlite3.connect(state / "runtime.sqlite")) as catalog:
        catalog.execute("PRAGMA user_version=99")
    cli("update", "--assets-dir", candidate, "--update-sha256", digest(candidate / "update.json"), expected=None)
    assert binary.readlink() == installed_link and lock.read_bytes() == lock_bytes
    print("Published v0.2.1 -> packaged update: byte-identical lock, original request and commit recovery, "
          "new plan/apply, and the lock move passed.")
    upgrade_stock_installation(args, directory, installer, old_assets)
    if args.next:
        interrupted_update(args, directory)


def self_update_journey(args, directory):
    version = args.release
    bundle_pin, released_image = RELEASES[version]
    user, project, data, old_assets = (directory / name for name in ("user", "project", "data", "old"))
    for path in (user, project, data, old_assets):
        path.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(user))
    run([stage_old(old_assets, args.old_assets, version), "install", "--bundle", old_assets / "bundle.json",
         "--bundle-sha256", bundle_pin, "--activate", "--no-input"], env, project)
    binary = user / ".local/bin/migra"

    def cli(*arguments, expected=0):
        return json.loads(run([binary, *arguments, "--no-input", "--output", "json"],
                              env, project, expected))["data"]

    def shown(request):
        return cli("request", "show", request) | dict(observed_at=None)

    assert cli("version")["executable_digest"] == released_image
    lock = legacy_lock(cli, project, version)
    database, selection, draft = legacy_project(cli, project, user / ".migra", data, lock)
    changes = {
        "old-environment": ("env", "create", "staging"),
        "old-change": ("change", "new", "--name", "Second", "--source-file", "change.toml"),
        "old-target": ("target", "register", "Second", "--adapter", "migra.sqlite",
                       "--connection-ref", "sqlite", "--scope-ref", SCOPE),
    }
    for request, arguments in changes.items():
        cli(*arguments, "--request-id", request)
    applied_plan = forward(cli, project, selection, draft, "old-plan")
    applied = cli("apply", "--plan", applied_plan, "--request-id", "old-apply")
    assert applied["run"]["status"] == "succeeded"
    waiting_plan = add_column(cli, project, selection, draft, "before_update")
    requests = {request: shown(request) for request in (*changes, "old-plan", "old-apply", "before_update-plan")}
    lock_bytes = lock.read_bytes()

    update = ("update", "--assets-dir", args.candidate, "--update-sha256", digest(args.candidate / "update.json"))
    assert cli(*update)["changed"] and not cli(*update)["changed"]
    candidate_image = cli("version")["executable_digest"]
    assert candidate_image != released_image and lock.read_bytes() == lock_bytes
    cli("lock", "check", "--cli")
    for request, original in requests.items():
        assert shown(request) == original, request
    for request, arguments in changes.items():
        cli(*arguments, "--request-id", request)
        assert shown(request) == requests[request], request
    assert cli("apply", "--plan", applied_plan, "--request-id", "old-apply")["receipt_ref"] == applied["receipt_ref"]
    # A plan keeps the runtime that created it, so the new CLI refuses to start it.
    cli("apply", "--plan", waiting_plan, "--request-id", "late-apply", expected=4)
    assert len(target_commits(database)) == 1
    new_plan = add_column(cli, project, selection, draft, "after_update")
    upgraded_apply = ("apply", "--plan", new_plan, "--request-id", "upgraded-apply")
    kill_after_commit([binary, *upgraded_apply], database, env, project)
    stopped = cli("request", "show", "upgraded-apply")["run_id"]
    assert cli("run", "reconcile", stopped)["run"]["status"] == "succeeded"
    assert cli(*upgraded_apply)["run"]["id"] == stopped
    assert len(target_commits(database)) == 2
    assert lock.read_bytes() == lock_bytes
    move_lock(cli, project, selection, draft, args.candidate)
    columns = [name for (name,) in sql(database, "SELECT name FROM pragma_table_info('legacy_table')")]
    assert columns == ["id", "after_update", "after_lock"], columns
    # The home already stores what init needs, as the old version stored it.
    later = directory / "later"
    later.mkdir(mode=0o700)
    for arguments in (("init", "--project-id", "later-fixture", "--request-id", "later-init"),
                      (*changes["old-environment"], "--request-id", "old-environment")):
        run([binary, *arguments, "--no-input", "--output", "json"], env, later)
    print(f"Published v{version} -> its own update command: original requests, run and lock, "
          "new plan/apply, the lock move, and a new project passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--from", dest="release", choices=RELEASES, default="0.2.1",
                        help="published release to update from")
    parser.add_argument("--old-assets", type=Path)
    parser.add_argument("--next", type=Path)
    parser.add_argument("--gdb", default="gdb")
    parser.add_argument("--homebrew", action="store_true", help="exercise only the new Homebrew package")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="migra-cli-update-") as temporary:
        directory = Path(temporary).resolve()
        if args.homebrew:
            homebrew_journey(args.candidate, directory)
        elif args.release != "0.2.1":
            self_update_journey(args, directory)
        else:
            journey(args, directory)


if __name__ == "__main__":
    main()
