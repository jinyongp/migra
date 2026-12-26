#!/usr/bin/env python3
"""Continue managed databases from other folders and other Migra homes.

Each case uses an installed release package as an operator does. One machine
starts a project and changes a database. Then other machines, with nothing but
a checkout of the project files and their own connection policy, go on.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import time
from traceback import print_exception
import zlib

import d1_stand_in

SCRIPTS = Path(__file__).resolve().parent
UPDATE = runpy.run_path(str(SCRIPTS / "test-cli-update.py"))
POSTGRES = runpy.run_path(str(SCRIPTS / "test-cli-postgres.py"))
FIXTURE = POSTGRES["FIXTURE"]
run, write, sql = UPDATE["run"], UPDATE["write"], UPDATE["sql"]

TERN_FILES = {
    "001_first.sql": "SELECT 1;\n",
    "002_second.sql": "SELECT 1;\n",
    "003_parts.sql": "CREATE TABLE parts (id int PRIMARY KEY);\n"
                     "---- create above / drop below ----\nDROP TABLE parts;\n",
    "004_size.sql": "ALTER TABLE orders ADD COLUMN size int;\n",
    "005_color.sql": "ALTER TABLE orders ADD COLUMN color text;\n",
    "006_weight.sql": "ALTER TABLE orders ADD COLUMN weight int;\n",
}


class Machine:
    """One Migra home with an installed CLI."""

    def __init__(self, home, assets=None, **environment):
        self.home, self.state = home, home / ".migra"
        self.environment = environment
        self.env = dict(os.environ, HOME=str(home), **environment)
        self.binary = home / ".local/bin/migra"
        if assets:
            home.mkdir(mode=0o700)
            run(["sh", assets / "install.sh", "--activate", "--assets-dir", assets], self.env, home)

    @classmethod
    def published(cls, home, version):
        machine = cls(home)
        assets = home.with_name(home.name + "-assets")
        for path in (home, assets):
            path.mkdir(mode=0o700)
        installer = UPDATE["stage_old"](assets, None, version)
        run([installer, "install", "--bundle", assets / "bundle.json", "--bundle-sha256",
             UPDATE["RELEASES"][version][0], "--activate", "--no-input"], machine.env, home)
        return machine

    def update(self, folder, assets):
        assert self.cli(folder)("update", "--assets-dir", assets,
                                "--update-sha256", UPDATE["digest"](assets / "update.json"))["changed"]

    def cli(self, folder):
        def command(*arguments, expected=0):
            return json.loads(run([self.binary, *arguments, "--no-input", "--output", "json"],
                                  self.env, folder, expected))["data"]
        return command

    def restore(self, home):
        """The same home from a backup, at another path."""
        subprocess.run(["cp", "-a", self.home, home], check=True)
        shutil.rmtree(self.home)
        restored = Machine(home, **self.environment)
        # The link that the installer made still names the old path.
        [restored.binary] = [path for path in (home / ".local/share/migra/installations").glob("*/migra")]
        return restored


def refused(reason, action, *arguments):
    try:
        action(*arguments)
    except AssertionError as error:
        assert reason in str(error), error
    else:
        raise AssertionError(f"{reason} did not stop {arguments}")


def checkout(source, folder):
    """The project files as a repository brings them, without file identities."""
    shutil.copytree(source, folder)
    return folder


def live(command, selection, failed=()):
    """The state of the database. `failed` are the runs that failed on this machine."""
    [item] = command("status", "--live", "--target", selection["target"], "--scope", selection["scope"],
                     "--graph", selection["graph"])["items"]
    assert item["authority_state"] == "initialized", item
    unsettled = [entry for entry in item["coverage"] if entry["status"] != "satisfied"]
    reported = [entry["subject_ref"] for entry in unsettled if entry["code"] == "run.failed"]
    assert reported == list(failed), (reported, failed)
    unsettled = [entry for entry in unsettled if entry["code"] != "run.failed"]
    if (item.get("external_history") or {}).get("schema_state") == "current":
        # A baseline or an SQL file leaves no frontier. The schema is compared.
        unsettled = [entry for entry in unsettled if entry["code"] != "target_frontier"]
    assert item["coverage"] and not unsettled, (unsettled, item.get("external_history"))
    return item


def runs(command, selection):
    items = command("run", "list", "--target", selection["target"])["items"]
    return {item["run"]["id"] if "run" in item else item["id"] for item in items}


class D1:
    """How the project and the operator name the D1 stand-in."""
    adapter = "migra.d1"
    connection = """endpoint = { kind = "registered", profile_ref = "d1-rest-v1", payload = { file = "d1.json", bindings = {} } }
credential = { kind = "provider", provider = "local", reference = "fixture-token" }"""
    account = "a" * 32

    @classmethod
    def access(cls, database):
        token = database.with_name("token")
        token.write_text(d1_stand_in.TOKEN + "\n", encoding="ascii")
        return ("--secret-file", token, "--account-id", cls.account,
                "--database-id", "11111111-2222-3333-4444-555555555555")


class Sqlite:
    """A folder on a machine that changes the SQLite or D1 database."""

    def __init__(self, machine, folder, selection=None, database=None):
        self.machine, self.folder = machine, folder
        self.command = machine.cli(folder)
        self.selection, self.database = selection, database

    def join(self, database, kind=UPDATE["SqliteFile"], request="join-target"):
        """What another machine needs: the project, a target and a policy."""
        self.command("init")
        self.database = database
        self.selection = UPDATE["register_database"](
            self.command, self.machine.state, database, self.folder / "migra.lock.json", kind, request,
            by_hand=False)

    def plan(self, column):
        (self.folder / "payload.json").write_text(json.dumps(dict(
            kind="add_nullable_column", table="legacy_table", column=dict(name=column, type="text"))),
            encoding="utf-8")
        draft = self.command("change", "new", "--name", column, "--source-file", "change.toml")["resource"]["id"]
        return UPDATE["forward"](self.command, self.folder, self.selection, draft, f"{column}-plan")

    def add(self, column):
        applied = self.command("apply", "--plan", self.plan(column), "--request-id", f"{column}-apply")
        assert applied["run"]["status"] == "succeeded", applied
        return applied["run"]["id"]

    def live(self, *failed):
        return live(self.command, self.selection, failed)

    def columns(self):
        return [name for (name,) in sql(self.database, "SELECT name FROM pragma_table_info('legacy_table')")]


def start_sqlite(machine, root, version, kind=UPDATE["SqliteFile"], released=False):
    source, data = root / "source", root / "data"
    source.mkdir(mode=0o700)
    data.mkdir(mode=0o700, exist_ok=True)
    command = machine.cli(source)
    lock = UPDATE["legacy_lock"](command, source, version)
    if kind is D1:
        write(source / "d1.json", {})
    database, selection, draft = UPDATE["legacy_project"](
        command, source, machine.state, data, lock, kind, by_hand=released)
    created = UPDATE["forward"](command, source, selection, draft, "create-plan")
    assert command("apply", "--plan", created, "--request-id", "create-apply")["run"]["status"] == "succeeded"
    return Sqlite(machine, source, selection, database)


def d1_machines(candidate, version, root):
    data = root / "data"
    data.mkdir(mode=0o700)
    with d1_stand_in.serve(data / "target.sqlite", D1.account) as origin:
        sqlite_machines(candidate, version, root, D1, MIGRA_ATOMIC_D1_ORIGIN=origin)


def sqlite_machines(candidate, version, root, kind=UPDATE["SqliteFile"], **environment):
    first = Machine(root / "first", candidate, **environment)
    source = start_sqlite(first, root, version, kind)
    original = source.add("one")

    clone = Sqlite(first, checkout(source.folder, root / "clone"), source.selection, source.database)
    refused("local.folder-project", clone.live)
    clone.command("init")
    clone.add("clone")
    source.add("source")
    shutil.rmtree(source.folder)
    clone.add("alone")

    second = Machine(root / "second", candidate, **environment)
    remote = Sqlite(second, checkout(clone.folder, root / "remote"))
    remote.join(clone.database, kind)
    known = clone.live()
    assert remote.live()["frontier"] == known["frontier"]
    assert original in runs(remote.command, remote.selection)
    plan = remote.command("run", "show", original)["run"]["plan_id"]
    here, there = (user.command("plan", "show", plan)["summary"] for user in (remote, clone))
    # Every home shows the plan with the target that it registered itself.
    for summary, user in ((here, remote), (there, clone)):
        assert summary.pop("selection")["selection"]["target_ref"] == user.selection["target"], summary
    assert here == there, (here, there)
    remote.command("plan", "export", plan, "--out", root / "exported.json")
    # Repeating the original request here returns the original result.
    for selected in (("--plan", plan), ("--plan-file", root / "exported.json")):
        repeated = remote.command("apply", *selected, "--request-id", "one-apply")["run"]
        assert (repeated["id"], repeated["status"]) == (original, "succeeded"), repeated
    remote.add("remote")
    assert clone.live()["frontier"] == remote.live()["frontier"] != known["frontier"]

    # A backup of the home goes on where the database is, not where it was.
    restored = first.restore(root / "restored")
    remote.add("newer")
    clone = Sqlite(restored, clone.folder, clone.selection, clone.database)
    assert clone.live()["frontier"] == remote.live()["frontier"]
    clone.add("restored")
    remote.add("last")
    assert remote.columns() == ["id", "one", "clone", "source", "alone", "remote", "newer", "restored",
                                "last"], remote.columns()


def sqlite_contention(candidate, version, root):
    """Two machines that change one database at the same time."""
    clone = start_sqlite(Machine(root / "first", candidate), root, version)
    remote = Sqlite(Machine(root / "second", candidate), checkout(clone.folder, root / "remote"))
    remote.join(clone.database)

    # Both plan at the same state. Only one of them can apply.
    late, early = remote.plan("late"), clone.plan("early")
    clone.command("apply", "--plan", early, "--request-id", "early-apply")
    remote.command("apply", "--plan", late, "--request-id", "late-apply", expected=4)
    lost = remote.command("request", "show", "late-apply")["run_id"]

    # The change is in the database, but the machine that made it stopped.
    stopped = remote.plan("stopped")
    UPDATE["kill_after_commit"]([remote.machine.binary, "apply", "--plan", stopped, "--request-id",
                                 "stopped-apply"], remote.database, remote.machine.env, remote.folder)
    clone.add("after_stop")
    request = remote.command("request", "show", "stopped-apply")["run_id"]
    assert remote.command("run", "reconcile", request)["run"]["status"] == "succeeded"
    remote.add("last")
    assert clone.live()["frontier"] == remote.live(lost)["frontier"]
    assert remote.columns() == ["id", "early", "stopped", "after_stop", "last"], remote.columns()


def sqlite_same_requests(candidate, version, root, release=None):
    """Two databases of a project, which two machines changed with the same request IDs."""
    owners, users = [], []
    third = Machine(root / "third", candidate)
    for name in ("staging", "production"):
        place = root / name
        place.mkdir(mode=0o700)
        machine = Machine.published(place / "home", release) if release else Machine(place / "home", candidate)
        owner = start_sqlite(machine, place, release or version, released=bool(release))
        owner.add("shared")
        if release:
            machine.update(owner.folder, candidate)
            owner.add("moved")
        owners.append(owner)
        users.append(Sqlite(third, checkout(owner.folder, root / f"third-{name}")))
        users[-1].join(owner.database, request=f"{name}-target")
    if release:
        # Migra 0.5.0 and older named a run after its request alone.
        assert users[0].live()["frontier"] == owners[0].live()["frontier"]
        refused("history.run-id", users[1].live)
        users[0].add("third")
        return
    known = [{run for run in runs(user.command, user.selection)} for user in users if user.live()]
    assert known == [runs(owner.command, owner.selection) for owner in owners] and not known[0] & known[1], known
    for owner, user in zip(owners, users):
        user.add(f"third_{owner.folder.parent.name}")
        owner.add("last")
        assert user.live()["frontier"] == owner.live()["frontier"]
        assert user.columns() == ["id", "shared", f"third_{owner.folder.parent.name}", "last"], user.columns()


def sqlite_copies(candidate, version, root):
    """A copy of a managed file has the same history. A home uses only one of the two."""
    def copied(name):
        (root / name).mkdir(mode=0o700)
        return Path(shutil.copy(source.database, root / name / source.database.name))

    def joined(machine, database, name):
        user = Sqlite(machine, checkout(source.folder, root / f"{name}-folder"))
        user.join(database, request=f"{name}-target")
        return user

    first = Machine(root / "first", candidate)
    source = start_sqlite(first, root, version)
    copy = copied("copy")
    rehearsal = joined(first, copy, "rehearsal")
    refused("history.database-copy", rehearsal.live)
    refused("history.database-copy", rehearsal.plan, "rehearsed")
    source.add("original")

    # The first of the two that a home uses counts, also if it made neither.
    second = Machine(root / "second", candidate)
    user = joined(second, source.database, "user")
    user.add("used")
    refused("history.database-copy", joined(second, copy, "unused").live)
    user.add("still_used")

    # A file that moved is not a copy.
    moved = copied("moved")
    source.database.unlink()
    moved = joined(second, moved, "moved")
    moved.add("moved")
    assert moved.columns() == ["id", "original", "used", "still_used", "moved"], moved.columns()


def sqlite_records(candidate, version, root):
    """What a home may add to a database, and what it may take from one."""
    owners = []
    for name in ("staging", "production"):
        place = root / name
        place.mkdir(mode=0o700)
        owners.append(start_sqlite(Machine(place / "home", candidate), place, version))
        owners[-1].add(name)
    staging, production = owners

    # A run that cannot leave its record changes nothing.
    change(staging.database, """
        CREATE TRIGGER refuse BEFORE INSERT ON _migra_evidence BEGIN SELECT RAISE(ABORT, 'refused'); END
    """)
    unrecorded = staging.plan("unrecorded")
    refused("history.not-recorded", staging.command, "apply", "--plan", unrecorded, "--request-id", "unrecorded")
    assert staging.columns() == ["id", "staging"], staging.columns()
    change(staging.database, "DROP TRIGGER refuse")
    staging.add("recorded")

    # A run of another database, whoever wrote it here, does not count for either.
    change(staging.database, f"ATTACH '{production.database}' AS other",
           "INSERT OR IGNORE INTO _migra_evidence SELECT * FROM other._migra_evidence",
           "INSERT INTO _migra_run SELECT * FROM other._migra_run ORDER BY result_revision DESC LIMIT 1")
    machine = Machine(root / "machine", candidate)
    for owner, reason in ((staging, "history.evidence"), (production, None)):
        name = owner.folder.parent.name
        user = Sqlite(machine, checkout(owner.folder, root / f"user-{name}"))
        user.join(owner.database, request=f"{name}-target")
        if reason:
            refused(reason, user.live)
        else:
            assert user.live()["frontier"] == owner.live()["frontier"]


def change(database, *statements):
    with closing(sqlite3.connect(database)) as connection, connection:
        for statement in statements:
            connection.execute(statement)


def interrupted_lock_update(user, version):
    """Stops an update of the lock between its file and its record, then repeats it."""
    lock = user.folder / "migra.lock.json"
    command = ["lock", "update", "--cli", version, "--if-revision",
               user.command("lock", "check", "--cli")["lock_revision"], "--request-id", "pin"]
    before = lock.stat().st_ino
    with subprocess.Popen([user.machine.binary, *command], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          env=user.machine.env, cwd=user.folder) as process:
        while lock.stat().st_ino == before:
            assert process.poll() is None, "The lock did not change."
        process.kill()
    # The next command takes the file as it is.
    user.live()
    assert user.command("request", "show", "pin")["disposition"] == "accepted"
    for replayed in (False, True):
        repeated = user.command(*command)["mutation"]
        assert (repeated["disposition"], repeated["replayed"]) == ("committed", replayed), repeated


def sqlite_release(release, candidate, version, root):
    """A database that a published version manages, and folders it could not connect."""
    first = Machine.published(root / "first", release)
    source = start_sqlite(first, root, release, released=True)
    source.add("old")
    clone = Sqlite(first, checkout(source.folder, root / "clone"), source.selection, source.database)
    # Published versions cannot do this, and leave their failed attempt behind.
    clone.command("init", expected=None)
    first.update(source.folder, candidate)
    clone.command("init")

    second = Machine(root / "second", candidate)
    remote = Sqlite(second, checkout(source.folder, root / "remote"))
    remote.join(source.database)
    # Only the first home has the history until it changes the database again.
    refused("history.runs-missing", remote.plan, "early")
    clone.add("clone")
    remote.add("remote")
    assert clone.live()["frontier"] == remote.live()["frontier"]

    # A lock that one folder moved to the new version counts in the others.
    lock = clone.folder / "migra.lock.json"
    interrupted_lock_update(clone, version)
    for user in (source, remote):
        assert (user.folder / lock.name).read_bytes() != lock.read_bytes()
        shutil.copyfile(lock, user.folder / lock.name)
        user.add(f"moved_{user.folder.name}")
    assert clone.live()["frontier"] == source.live()["frontier"] == remote.live()["frontier"]


def postgres_machines(candidate, version, root, server, release=None):
    address, execute = server
    database = f"continued_{(release or 'candidate').replace('.', '_')}"
    execute("createdb", "-U", "migra_fixture", database)
    execute("psql", "-U", "migra_fixture", "-d", database, "-v", "ON_ERROR_STOP=1", "-c",
            "CREATE TABLE public.orders (id bigint PRIMARY KEY, note text NOT NULL);"
            "INSERT INTO public.orders VALUES (1, 'before adoption');"
            "CREATE TABLE public.schema_version (version int4 NOT NULL);"
            "INSERT INTO public.schema_version VALUES (2)")

    def operator(machine, folder, released=False):
        user = POSTGRES["Operator"](machine.home, folder, root.parent, address, execute, database, released)
        user.binary = machine.binary
        return user

    def files(user, request, *selected, down=False):
        planned = user.cli("plan", "create", "--sql-source", "files.json", *selected, *user.select,
                           "--request-id", f"{request}-plan")["plan"]["id"]
        applied = user.cli("apply", "--plan", planned, "--request-id", f"{request}-apply",
                           *(("--allow-data-loss",) if down else ()))
        assert applied["run"]["status"] == "succeeded", applied

    def change(user, request, planned):
        applied = user.cli("apply", "--plan", planned, "--request-id", f"{request}-apply")
        assert applied["run"]["status"] == "succeeded", applied

    def join(machine, folder):
        user = operator(machine, folder)
        user.cli("init")
        user.register()
        user.connect_managed()
        user.continue_history()
        return user

    def same(*users):
        states = [live(user.cli, user.selection) for user in users]
        assert all(state["frontier"] == states[0]["frontier"] for state in states), states
        assert all(state.get("external_history") == states[0].get("external_history") for state in states), states

    machine = Machine.published(root / "first", release) if release else Machine(root / "first", candidate)
    source = root / "source"
    (source / "tern").mkdir(parents=True, mode=0o700)
    for name, body in TERN_FILES.items():
        (source / "tern" / name).write_text(body, encoding="utf-8")
    write(source / "files.json", POSTGRES["FILE_SOURCE"])
    first = operator(machine, source, bool(release))
    first.create(release or version)
    first.register()
    first.adopt()
    first.continue_history()
    files(first, "parts", "--sql-next", "003_parts.sql")

    remote = checkout(source, root / "remote")
    second = join(Machine(root / "second", candidate), remote)
    if release:
        refused("history.runs-missing", files, second, "early", "--sql-next", "004_size.sql")
        machine.update(source, candidate)
        files(first, "size", "--sql-next", "004_size.sql")
        same(first, second)
        files(second, "color", "--sql-next", "005_color.sql")
    else:
        same(first, second)
        # Undoing a file needs what the other machine recorded about it.
        files(second, "undo", "--sql-down-to", "2", down=True)
        files(second, "again", "--sql-next", "003_parts.sql", "--sql-through", "004_size.sql")
        same(first, second)
        files(first, "color", "--sql-next", "005_color.sql")
        labels = second.build_change(POSTGRES["LABELS"])
        change(second, "labels", second.plan_forward(labels, "labels"))
        same(first, second)
        # The table that one machine made is dropped by the other.
        # That leaves no version to compare the schema with, until the next change.
        change(first, "drop", first.plan("drop", dict(type="down")))
        assert first.sql("SELECT to_regclass('public.labels') IS NULL") == "t"
        again = second.plan_forward(labels, "labels-again")
        change(second, "labels-again", again)
        same(first, second)
        assert first.sql("SELECT count(*) FROM public.labels") == "0"
        # Both the check of a plan and a preserved range reach across machines.
        marks = first.plan_forward(first.build_change(
            POSTGRES["LABELS"] | dict(table=dict(schema="public", name="marks"))), "marks")
        change(first, "marks", marks)
        [check] = first.cli("verify", *first.select, "--contract-ref", again,
                            "--predicate", "target.identity_scope_and_profile")["gate"]["checks"]
        assert check["status"] == "satisfied", check
        squash = first.cli("squash", "create", "--from", again, "--to", marks)
        assert len(squash["originals"]) == 2, squash
    files(first, "weight", "--sql-next", "006_weight.sql")
    same(first, second)
    assert first.sql("SELECT version FROM public.schema_version") == "6"
    assert first.sql("SELECT id, note, size, color, weight FROM public.orders") == "1|before adoption|||"
    assert first.sql("SELECT count(*) FROM public.parts") == "0"
    # Nothing that grants access gets into the database.
    kept = first.sql("SELECT encode(record, 'hex') FROM _migra.records WHERE namespace = 'run' AND id_right = ''"
                     " UNION ALL SELECT encode(string_agg(record, '' ORDER BY id_right), 'hex')"
                     " FROM _migra.records WHERE namespace = 'run' AND id_right <> '' GROUP BY id_left").split()
    kept = [bytes.fromhex(row) for row in kept]
    kept = b"\n".join(row if row.startswith(b"{") else zlib.decompress(row) for row in kept)
    assert TERN_FILES["003_parts.sql"].splitlines()[0].encode() in kept
    grants = [(first.directory / "password").read_bytes(), b'"valid_until"', b'"certificate_authority"',
              b'"dispatch_graphs"', b'"secret_provider"']
    assert not [grant for grant in grants if grant in kept], "access"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--major", type=int, choices=(17, 18), action="append",
                        help="PostgreSQL version; repeat it for both")
    parser.add_argument("--from", dest="releases", choices=UPDATE["RELEASES"], action="append", default=[],
                        help="also continue databases of this published release")
    parser.add_argument("--d1-local", action="store_true",
                        help="also use a local stand-in for D1; the candidate must be built with the "
                             "atomic-test-fixtures feature")
    parser.add_argument("--case", dest="only", action="append", help="run only this case")
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()
    candidate = args.candidate.resolve()
    version = json.loads((candidate / "update.json").read_bytes())["version"]
    with TemporaryDirectory(prefix="migra-continuation-") as temporary:
        directory = Path(temporary).resolve()
        cases = {"sqlite": lambda root: sqlite_machines(candidate, version, root),
                 "sqlite contention": lambda root: sqlite_contention(candidate, version, root),
                 "sqlite same requests": lambda root: sqlite_same_requests(candidate, version, root),
                 "sqlite copies": lambda root: sqlite_copies(candidate, version, root),
                 "sqlite records": lambda root: sqlite_records(candidate, version, root)}
        if args.d1_local:
            cases["d1"] = lambda root: d1_machines(candidate, version, root)
        for release in args.releases:
            cases[f"sqlite from {release}"] = (
                lambda root, release=release: sqlite_release(release, candidate, version, root))
        if args.releases:
            cases["sqlite same requests from a release"] = (
                lambda root: sqlite_same_requests(candidate, version, root, args.releases[-1]))
        servers = []
        FIXTURE["make_tls"](directory)
        password = directory / "password"
        password.touch(mode=0o600)
        password.write_text(secrets.token_hex(32), encoding="ascii")
        try:
            for major in args.major or [18]:
                servers.append(FIXTURE["docker_postgres"](directory, major))
                server = servers[-1].__enter__()
                cases[f"postgresql {major}"] = (
                    lambda root, server=server: postgres_machines(candidate, version, root, server))
                if "0.5.0" in args.releases:
                    cases[f"postgresql {major} from 0.5.0"] = (
                        lambda root, server=server: postgres_machines(candidate, version, root, server, "0.5.0"))
            if args.only:
                cases = {name: cases[name] for name in args.only}
            failed = run_cases(cases, directory, args.jobs)
        finally:
            for server in servers:
                server.__exit__(None, None, None)
    if failed:
        raise SystemExit(f"Cases failed: {', '.join(failed)}")


def run_cases(cases, directory, jobs):
    def run_case(name):
        root = directory / name.replace(" ", "-")
        root.mkdir(mode=0o700)
        began = time.monotonic()
        try:
            cases[name](root)
            failure = None
        except Exception as error:  # Report every case, not only the first failure.
            failure = error
        print(f"--- {name} {'failed' if failure else 'passed'} in {time.monotonic() - began:.0f}s", flush=True)
        return name, failure

    failed = []
    with ThreadPoolExecutor(jobs) as pool:
        for name, failure in pool.map(run_case, cases):
            if failure:
                failed.append(name)
                print_exception(failure)
    return failed


if __name__ == "__main__":
    main()
