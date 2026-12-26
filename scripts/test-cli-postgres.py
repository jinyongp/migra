#!/usr/bin/env python3
"""Adopt and change a PostgreSQL database with an installed release package.

The steps are the operator steps of docs/postgresql.md, and of "Apply
PostgreSQL SQL files" in docs/adoption.md with the published tern.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from difflib import unified_diff
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import tarfile
import tempfile
import time
from urllib.request import urlopen

SCRIPTS = Path(__file__).resolve().parent
FIXTURE = runpy.run_path(str(SCRIPTS / "test-postgres-first-migration.py"))
UPDATE = runpy.run_path(str(SCRIPTS / "test-cli-update.py"))
run, write = UPDATE["run"], UPDATE["write"]

PROJECT, SCOPE, GRAPH = "postgres-package", "orders", "main"
PROFILE = "postgres-tcp-v1"
# The same query as in docs/postgresql.md.
PHYSICAL_TARGET = r"""
SELECT 'postgresql:' || encode(sha256(
         convert_to('migra/postgresql-database-identity/1', 'UTF8') || '\x00'::bytea
         || int8send(system_identifier) || substring(int8send(d.oid::int8) FROM 5)), 'hex')
FROM pg_control_system(), pg_database AS d
WHERE d.datname = current_database()
"""
CHANGE = UPDATE["CHANGE"].replace("sqlite.schema.transactional", "postgresql.schema.transactional")

TERN = "https://github.com/jackc/tern/releases/download/v2.4.3/tern_2.4.3_linux_amd64.tar.gz"
TERN_DIGEST = "2d31445173deaf7c0b7d6afbe405168187a914717a0b8db60d1381b43b9bd999"
TERN_LOCK = 9628173550095224
LABEL = "Größe"
FILES = {
    "001_seen.sql": """CREATE TABLE seen (id int PRIMARY KEY, at timestamp);
CREATE TYPE mood AS ENUM ('a');
""",
    "002_two.sql": """INSERT INTO seen VALUES (1);
---- create above / drop below ----
DELETE FROM seen;
""",
    "003_notes.sql": """
-- adds {{.label}}; not a split
CREATE TABLE {{.schema}}.notes (id bigserial, note text DEFAULT 'a;b', m mood);
CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN NEW.note := '{{.label}}' || TG_OP; RETURN NEW; END $$;
CREATE TRIGGER t BEFORE INSERT ON notes FOR EACH ROW EXECUTE FUNCTION f();
SET LOCAL TimeZone = 'Asia/Seoul';
/* c1 /* nested; */ */\tINSERT INTO notes (m) SELECT 'a' FROM generate_series(1, 3);
SELECT setval('notes_id_seq', 40);
ALTER TABLE seen ADD CONSTRAINT late CHECK (id > 0) NOT VALID; ALTER TABLE seen VALIDATE CONSTRAINT late;
UPDATE seen SET at = timestamptz '2024-01-01 00:00+00';
GRANT SELECT ON notes TO PUBLIC;
ALTER TABLE orders ADD COLUMN priority int DEFAULT 5;
---- create above / drop below ----
DROP TABLE {{.schema}}.notes;
""",
    "004_slow.sql": "INSERT INTO notes (m) VALUES ('a');\nSELECT pg_sleep(5);\n",
    "005_later.sql": "UPDATE orders SET note = 'after';\nCREATE INDEX later ON notes (note);\n",
    "006_tail.sql": "ALTER TABLE orders ADD COLUMN tail int;\n",
    "007_never.sql": "SELECT 1;\n",
}
FILE_SOURCE = dict(
    kind="migra.sql_source", format_revision=1, source_id="tern", directory="tern", format="tern",
    record=dict(type="advance"),
    values=dict(schema=dict(type="identifier", value="public"), label=dict(type="text", value=LABEL)))
LABELS = dict(kind="create_table", table=dict(schema="public", name="labels"),
              columns=[dict(name="id", scalar="int64", nullable=False)])


def reference(domain, kind, value):
    """The reference of a small canonical document."""
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return dict(kind=kind, format_revision=1, byte_length=str(len(data)),
                digest="sha256:" + sha256(domain.encode() + b"\0" + data).hexdigest())


class Operator:
    """One Migra home and one project folder that use a database of the fixture.

    Releases up to 0.5.0 have no `target authorize`. Their operators write the
    policy files by hand, from what the CLI, the locked project files and the
    database say.
    """

    def __init__(self, home, project, directory, address, execute, database="migra_fixture", by_hand=False):
        self.by_hand = by_hand
        self.home, self.project, self.directory = home, project, directory
        self.host, self.port = address.split(":")
        self.execute, self.database = execute, database
        self.binary = home / ".local/bin/migra"
        self.env = dict(os.environ, HOME=str(home))

    def cli(self, *arguments, expected=0):
        return json.loads(run([self.binary, *arguments, "--no-input", "--output", "json"],
                              self.env, self.project, expected))["data"]

    def sql(self, statement):
        return self.execute("psql", "-U", "migra_fixture", "-d", self.database, "-v", "ON_ERROR_STOP=1",
                            "-XAt", "-c", statement).strip()

    def create(self, version):
        """Start the project, pin the CLI and describe the database."""
        self.cli("init", "--project-id", PROJECT)
        lock = self.cli("lock", "check", "--cli", expected=5)
        self.cli("lock", "update", "--cli", version, "--if-revision", lock["lock_revision"])
        (self.project / "migra.toml").write_text(f"""kind = "migra.project"
project_id = "{PROJECT}"
store_ref = "local"
sources = [{{ id = "draft", file = "change.toml" }}]
graphs = [{{ id = "{GRAPH}", source_refs = ["draft"] }}]
environments = []
[[scopes]]
id = "{SCOPE}"
adapter = "postgresql"
selector = {{ type = "postgresql.schemas", version = 1, names = ["public"] }}
[[connections]]
id = "orders-db"
adapter = "postgresql"
endpoint = {{ kind = "tcp_database", host = "localhost", port = {self.port}, database = "{self.database}", user = "migra_fixture", tls = {{ kind = "verify_full", trust_ref = "orders-ca" }} }}
credential = {{ kind = "provider", provider = "local", reference = "orders-password" }}
""", encoding="utf-8")

    def register(self):
        """Describe the database to this Migra home."""
        target_id = self.cli("target", "register", "Orders", "--adapter", "postgresql", "--connection-ref",
                             "orders-db", "--scope-ref", SCOPE)["resource"]["id"]
        self.selection = dict(target=target_id, scope=SCOPE, graph=GRAPH)
        self.select = ("--target", target_id, "--scope", SCOPE, "--graph", GRAPH)
        if not self.by_hand:
            return
        self.target = self.cli("target", "show", target_id)
        [self.profile] = [entry for entry in json.loads((self.project / "migra.lock.json").read_bytes())["profiles"]
                          if entry["profile_id"] == PROFILE]
        key = reference("migra/connection-policy-path/1/jcs-rfc8785-v1", "key",
                        dict(project=PROJECT, target=target_id, scope=SCOPE))["digest"].removeprefix("sha256:")
        self.policy = self.home / ".migra/connection-policies" / key
        (self.policy / "credentials").mkdir(mode=0o700, parents=True)
        for path in (self.policy.parent, self.policy, self.policy / "credentials"):
            path.chmod(0o700)
        for name, source in [("ca.der", "ca.der"), ("credentials/password", "password")]:
            (self.policy / name).write_bytes((self.directory / source).read_bytes())
            (self.policy / name).chmod(0o600)

    def connect(self, identity, **grant):
        authority = (self.directory / "ca.der").read_bytes()
        (self.policy / "policy.json").unlink(missing_ok=True)
        write(self.policy / "policy.json", dict(
            project_id=PROJECT, scope_id=SCOPE,
            target=dict(
                registered_target_id=self.selection["target"], binding=self.target["record_ref"],
                binding_revision=self.target["revision"], profile=self.profile,
                requested_scope=reference("migra/data/1/jcs-rfc8785-v1", "migra.data", dict(
                    type="postgresql.schemas", version=1, names=["public"])),
                expected_identity=dict(kind="database", physical_target_id=self.sql(PHYSICAL_TARGET), **identity)),
            address=self.host, trust_ref="orders-ca", secret_ref="orders-password", credential_provider_id="local",
            certificate_authority=dict(digest="sha256:" + sha256(authority).hexdigest(),
                                       byte_length=str(len(authority))),
            secret_provider=self.profile["runtime_manifest"],
            minimum_server_version=int(self.sql("SHOW server_version_num")) // 10000 * 10000,
            valid_until="2099-01-01T00:00:00Z", **grant))

    def authorize(self, *options):
        return self.cli("target", "authorize", *self.select, *options)

    def access(self):
        return "--secret-file", self.directory / "password", "--ca-file", self.directory / "ca.pem"

    def connect_managed(self):
        """Use a database that has its history."""
        if self.by_hand:
            self.connect(dict(authority_presence="present", target_incarnation="orders-1"), dispatch_graphs=[GRAPH])
        else:
            assert self.authorize(*self.access(), "--allow-apply")["authority_state"] == "initialized"

    def continue_history(self):
        """Let the SQL files record themselves in tern's table."""
        if not self.by_hand:
            # The password and the CA are kept.
            self.authorize("--allow-apply", "--allow-sql-files", "public.schema_version")
            return
        write(self.policy / "sql-file-policy.json", dict(
            format_revision=1, target_binding=self.target["record_ref"], target_revision=self.target["revision"],
            graph_id=GRAPH, valid_until="2099-01-01T00:00:00Z",
            ledger=dict(schema="public", table="schema_version")))

    def adopt(self):
        if self.by_hand:
            self.connect(dict(authority_presence="absent"), bootstrap=dict(graph_id=GRAPH, incarnation="orders-1"))
        else:
            self.authorize(*self.access(), "--allow-initialize", "--allow-apply")
        write(self.project / "history.json", dict(
            kind="migra.external_history_table_map", format_revision=1, source_id="tern",
            table=dict(schema="public", name="schema_version"), layout="checkpoint",
            columns=dict(key=["version"])))
        adoption = self.cli("plan", "create", "--adopt-existing", "--history-table-map", "history.json",
                            *self.select, "--request-id", "adopt-orders")["plan"]["id"]
        self.cli("plan", "show", adoption)
        applied = self.cli("apply", "--plan", adoption, "--request-id", "apply-adopt")
        assert applied["run"]["status"] == "succeeded"
        if self.by_hand:
            self.connect_managed()

    def build_change(self, payload):
        """Build the change in change.toml with this payload."""
        write(self.project / "payload.json", payload)
        (self.project / "change.toml").write_text(CHANGE, encoding="utf-8")
        draft = self.cli("change", "new", "--name", "Labels", "--source-file", "change.toml")["resource"]["id"]
        return self.cli("change", "build", draft,
                        "--if-revision", self.cli("change", "show", draft)["revision"])["candidate"]

    def plan(self, request, intent):
        write(self.project / f"{request}.json", dict(
            api_version=1, command=["plan", "create"], request_id=request,
            body=dict(intent=intent, selection=dict(type="scalar", selection=self.selection))))
        return self.cli("plan", "create", "--input", f"{request}.json")["plan"]["id"]

    def plan_forward(self, candidate, request):
        return self.plan(request, dict(type="forward", to=dict(type="exact", artifact=candidate)))


def journey(candidate, directory, address, execute):
    port = address.split(":")[1]
    user, project = directory / "home", directory / "project"
    for path in (user, project):
        path.mkdir(mode=0o700)
    operator = Operator(user, project, directory, address, execute)
    cli, sql, binary, env = operator.cli, operator.sql, operator.binary, operator.env
    run(["sh", candidate / "install.sh", "--activate", "--assets-dir", candidate], env, project)
    program = tern_program(directory)

    def tern(database, last, files=project / "tern", expected=0):
        config = directory / f"{database}.conf"
        config.write_text(f"""[database]
host = localhost
port = {port}
database = {database}
user = migra_fixture
password = {(directory / "password").read_text()}
version_table = public.schema_version
sslmode = verify-full
sslrootcert = {directory / "ca.pem"}
[data]
schema = public
label = {LABEL}
""", encoding="utf-8")
        completed = subprocess.run([program, "migrate", "-c", config, "-m", files, "-d", str(last)],
                                   capture_output=True, text=True, timeout=60)
        assert completed.returncode == expected, completed.stdout + completed.stderr

    held = (" FROM pg_locks WHERE locktype = 'advisory' AND granted"
            f" AND (classid::bigint << 32) | objid::bigint = {TERN_LOCK}")

    def lock_taken():
        """Wait until one of the two tools is at work."""
        for _ in range(100):
            if sql("SELECT count(*)" + held) == "1":
                return
            time.sleep(0.1)
        raise AssertionError("no tool took tern's lock")

    (project / "tern").mkdir()
    for name, body in FILES.items():
        (project / "tern" / name).write_text(body, encoding="utf-8")
    # A second database that tern alone brings to the same version.
    sql("CREATE DATABASE only_tern")
    for database in ("migra_fixture", "only_tern"):
        execute("psql", "-U", "migra_fixture", "-d", database, "-v", "ON_ERROR_STOP=1", "-c",
                "CREATE TABLE public.orders (id bigint PRIMARY KEY, note text NOT NULL);"
                "INSERT INTO public.orders VALUES (1, 'before adoption')")
    tern("migra_fixture", 2)

    operator.create(json.loads((candidate / "update.json").read_bytes())["version"])
    operator.register()
    operator.adopt()
    select = operator.select
    labels = operator.build_change(LABELS)
    change = operator.plan_forward(labels, "plan-labels")
    applied = cli("apply", "--plan", change, "--request-id", "apply-labels")
    assert applied["run"]["status"] == "succeeded"
    assert cli("apply", "--plan", change, "--request-id", "apply-labels")["run"]["id"] == applied["run"]["id"]
    assert sql("SELECT count(*) FROM public.labels") == "0"
    assert sql("SELECT id, note FROM public.orders") == "1|before adoption"
    [live] = cli("status", "--live", *select)["items"]
    assert live["authority_state"] == "initialized" and live["adoption_ref"]
    assert all(entry["status"] == "satisfied" for entry in live["coverage"]), live["coverage"]

    # tern's next files, recorded where tern looks.
    write(project / "files.json", FILE_SOURCE)
    operator.continue_history()

    def plan(name, request, *through, expected=0):
        planned = cli("plan", "create", "--sql-source", "files.json", "--sql-next", name, *through, *select,
                      "--request-id", request, expected=expected)
        return planned and planned["plan"]["id"]

    def version():
        return sql("SELECT version FROM public.schema_version")

    # Migra leaves the history alone while tern works on a file, here one that
    # goes on until the check is done and then fails.
    failing = directory / "failing"
    failing.mkdir()
    for name in ("001_seen.sql", "002_two.sql"):
        (failing / name).write_text(FILES[name], encoding="utf-8")
    (failing / "003_notes.sql").write_text("SELECT pg_sleep(50);\n", encoding="utf-8")
    first, second = plan("003_notes.sql", "plan-busy"), plan("003_notes.sql", "plan-notes")
    with ThreadPoolExecutor(1) as tools:
        working = tools.submit(tern, "migra_fixture", 3, failing, 1)
        lock_taken()
        busy = run([binary, "apply", "--plan", first, "--request-id", "apply-busy", "--no-input",
                    "--output", "json"], env, project, 4)
        assert b"history-in-use (object: public.schema_version)" in busy, busy
        assert sql("SELECT pg_cancel_backend(pid)" + held) == "t"
        working.result()
        assert version() == "2"
        assert cli("apply", "--plan", second, "--request-id", "apply-notes")["run"]["status"] == "succeeded"
        assert version() == "3"
        # tern waits while Migra works on two files, and goes on after them.
        slow = plan("004_slow.sql", "plan-slow", "--sql-through", "005_later.sql")
        working = tools.submit(cli, "apply", "--plan", slow, "--request-id", "apply-slow")
        lock_taken()
        tern("migra_fixture", 6)
        assert working.result()["run"]["status"] == "succeeded"
    assert version() == "6"
    assert sql("SELECT id, note, priority FROM public.orders") == "1|after|5"
    tern("only_tern", 6)
    shared, alone = (
        [line for line in execute("pg_dump", "-U", "migra_fixture", "-d", database, "--schema=public",
                                  "--exclude-table=public.labels").splitlines()
         if not line.startswith(("\\restrict", "\\unrestrict"))]
        for database in ("migra_fixture", "only_tern"))
    assert shared == alone, "\n".join(unified_diff(alone, shared, lineterm=""))
    # What tern wrote since is not Migra's to continue.
    plan("007_never.sql", "plan-never", expected=4)


def tern_program(directory):
    """The published tern, checked against its digest."""
    with urlopen(TERN, timeout=60) as response:
        archive = response.read()
    assert sha256(archive).hexdigest() == TERN_DIGEST
    program = directory / "tern"
    with tarfile.open(fileobj=io.BytesIO(archive)) as members, members.extractfile("tern") as source:
        program.write_bytes(source.read())
    program.chmod(0o700)
    return program


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--major", type=int, choices=(17, 18), default=18)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="migra-package-postgres-") as temporary:
        directory = Path(temporary).resolve()
        FIXTURE["make_tls"](directory)
        password = directory / "password"
        password.touch(mode=0o600)
        password.write_text(secrets.token_hex(32), encoding="ascii")
        with FIXTURE["docker_postgres"](directory, args.major) as (address, execute):
            journey(args.candidate.resolve(), directory, address, execute)
    print(f"The packaged CLI adopted a PostgreSQL {args.major} database and changed its schema.")


if __name__ == "__main__":
    main()
