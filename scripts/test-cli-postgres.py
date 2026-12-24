#!/usr/bin/env python3
"""Adopt and change a PostgreSQL database with an installed release package.

The steps are the operator steps of docs/postgresql.md. Everything the policy
file needs comes from the CLI, the locked project files or the database.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import secrets
import tempfile

SCRIPTS = Path(__file__).resolve().parent
FIXTURE = runpy.run_path(str(SCRIPTS / "test-postgres-first-migration.py"))
UPDATE = runpy.run_path(str(SCRIPTS / "test-cli-update.py"))
run, write = UPDATE["run"], UPDATE["write"]

PROJECT, SCOPE, GRAPH = "postgres-package", "orders", "main"
PROFILE = "postgres-tcp-v1"
DATABASE = ("-U", "migra_fixture", "-d", "migra_fixture", "-v", "ON_ERROR_STOP=1")
# The same query as in docs/postgresql.md.
PHYSICAL_TARGET = r"""
SELECT 'postgresql:' || encode(sha256(
         convert_to('migra/postgresql-database-identity/1', 'UTF8') || '\x00'::bytea
         || int8send(system_identifier) || substring(int8send(d.oid::int8) FROM 5)), 'hex')
FROM pg_control_system(), pg_database AS d
WHERE d.datname = current_database()
"""
CHANGE = UPDATE["CHANGE"].replace("sqlite.schema.transactional", "postgresql.schema.transactional")


def reference(domain, kind, value):
    """The reference of a small canonical document."""
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return dict(kind=kind, format_revision=1, byte_length=str(len(data)),
                digest="sha256:" + sha256(domain.encode() + b"\0" + data).hexdigest())


def journey(candidate, directory, address, execute):
    host, port = address.split(":")
    user, project = directory / "home", directory / "project"
    for path in (user, project):
        path.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(user))
    run(["sh", candidate / "install.sh", "--activate", "--assets-dir", candidate], env, project)
    binary = user / ".local/bin/migra"
    version = json.loads((candidate / "update.json").read_bytes())["version"]

    def cli(*arguments, expected=0):
        return json.loads(run([binary, *arguments, "--no-input", "--output", "json"],
                              env, project, expected))["data"]

    def sql(statement):
        return execute("psql", *DATABASE, "-XAt", "-c", statement).strip()

    sql("CREATE TABLE public.orders (id bigint PRIMARY KEY, note text NOT NULL)")
    sql("INSERT INTO public.orders VALUES (1, 'before adoption')")
    # What tern keeps: one row with the last version it applied.
    sql("CREATE TABLE public.schema_version (version int4 NOT NULL)")
    sql("INSERT INTO public.schema_version VALUES (1)")

    cli("init", "--project-id", PROJECT)
    cli("lock", "update", "--cli", version, "--if-revision", cli("lock", "check", "--cli", expected=5)["lock_revision"])
    [profile] = [entry for entry in json.loads((project / "migra.lock.json").read_bytes())["profiles"]
                 if entry["profile_id"] == PROFILE]
    (project / "migra.toml").write_text(f"""kind = "migra.project"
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
endpoint = {{ kind = "tcp_database", host = "localhost", port = {port}, database = "migra_fixture", user = "migra_fixture", tls = {{ kind = "verify_full", trust_ref = "orders-ca" }} }}
credential = {{ kind = "provider", provider = "local", reference = "orders-password" }}
""", encoding="utf-8")
    target_id = cli("target", "register", "Orders", "--adapter", "postgresql", "--connection-ref", "orders-db",
                    "--scope-ref", SCOPE)["resource"]["id"]
    target = cli("target", "show", target_id)

    key = reference("migra/connection-policy-path/1/jcs-rfc8785-v1", "key",
                    dict(project=PROJECT, target=target_id, scope=SCOPE))["digest"].removeprefix("sha256:")
    policy = user / ".migra/connection-policies" / key
    (policy / "credentials").mkdir(mode=0o700, parents=True)
    for path in (policy.parent, policy, policy / "credentials"):
        path.chmod(0o700)
    authority = (directory / "ca.der").read_bytes()
    for name, content in [("ca.der", authority),
                          ("credentials/password", (directory / "password").read_bytes())]:
        (policy / name).write_bytes(content)
        (policy / name).chmod(0o600)

    def connect(identity, **grant):
        (policy / "policy.json").unlink(missing_ok=True)
        write(policy / "policy.json", dict(
            project_id=PROJECT, scope_id=SCOPE,
            target=dict(
                registered_target_id=target_id, binding=target["record_ref"],
                binding_revision=target["revision"], profile=profile,
                requested_scope=reference("migra/data/1/jcs-rfc8785-v1", "migra.data", dict(
                    type="postgresql.schemas", version=1, names=["public"])),
                expected_identity=dict(kind="database", physical_target_id=sql(PHYSICAL_TARGET), **identity)),
            address=host, trust_ref="orders-ca", secret_ref="orders-password", credential_provider_id="local",
            certificate_authority=dict(digest="sha256:" + sha256(authority).hexdigest(),
                                       byte_length=str(len(authority))),
            secret_provider=profile["runtime_manifest"],
            minimum_server_version=int(sql("SHOW server_version_num")) // 10000 * 10000,
            valid_until="2099-01-01T00:00:00Z", **grant))

    select = ("--target", target_id, "--scope", SCOPE, "--graph", GRAPH)
    connect(dict(authority_presence="absent"), bootstrap=dict(graph_id=GRAPH, incarnation="orders-1"))
    write(project / "history.json", dict(
        kind="migra.external_history_table_map", format_revision=1, source_id="tern",
        table=dict(schema="public", name="schema_version"), layout="checkpoint", columns=dict(key=["version"])))
    adoption = cli("plan", "create", "--adopt-existing", "--history-table-map", "history.json", *select,
                   "--request-id", "adopt-orders")["plan"]["id"]
    cli("plan", "show", adoption)
    assert cli("apply", "--plan", adoption, "--request-id", "apply-adopt")["run"]["status"] == "succeeded"

    connect(dict(authority_presence="present", target_incarnation="orders-1"), dispatch_graphs=[GRAPH])
    (project / "change.toml").write_text(CHANGE, encoding="utf-8")
    write(project / "payload.json", dict(kind="create_table", table=dict(schema="public", name="labels"),
                                        columns=[dict(name="id", scalar="int64", nullable=False)]))
    draft = cli("change", "new", "--name", "Labels", "--source-file", "change.toml")["resource"]["id"]
    candidate_id = cli("change", "build", draft, "--if-revision", cli("change", "show", draft)["revision"])["candidate"]
    write(project / "forward.json", dict(
        api_version=1, command=["plan", "create"], request_id="plan-labels",
        body=dict(intent=dict(type="forward", to=dict(type="exact", artifact=candidate_id)),
                  selection=dict(type="scalar", selection=dict(target=target_id, scope=SCOPE, graph=GRAPH)))))
    change = cli("plan", "create", "--input", "forward.json")["plan"]["id"]
    applied = cli("apply", "--plan", change, "--request-id", "apply-labels")
    assert applied["run"]["status"] == "succeeded"
    assert cli("apply", "--plan", change, "--request-id", "apply-labels")["run"]["id"] == applied["run"]["id"]
    assert sql("SELECT count(*) FROM public.labels") == "0"
    assert sql("SELECT id, note FROM public.orders") == "1|before adoption"
    [live] = cli("status", "--live", *select)["items"]
    assert live["authority_state"] == "initialized" and live["adoption_ref"]
    assert all(entry["status"] == "satisfied" for entry in live["coverage"]), live["coverage"]

    # The earlier tool's next file, recorded where that tool looks.
    (project / "tern").mkdir()
    (project / "tern/002_priority.sql").write_text(
        "ALTER TABLE orders ADD COLUMN priority int DEFAULT 5;\nUPDATE orders SET note = 'after';\n"
        "---- create above / drop below ----\nALTER TABLE orders DROP COLUMN priority;\n", encoding="utf-8")
    write(project / "files.json", dict(kind="migra.sql_source", format_revision=1, source_id="tern",
                                      directory="tern", format="tern", record=dict(type="advance")))
    write(policy / "sql-file-policy.json", dict(
        format_revision=1, target_binding=target["record_ref"], target_revision=target["revision"], graph_id=GRAPH,
        valid_until="2099-01-01T00:00:00Z", ledger=dict(schema="public", table="schema_version")))
    file = cli("plan", "create", "--sql-source", "files.json", "--sql-next", "002_priority.sql", *select,
               "--request-id", "plan-priority")["plan"]["id"]
    assert cli("apply", "--plan", file, "--request-id", "apply-priority")["run"]["status"] == "succeeded"
    assert sql("SELECT id, note, priority FROM public.orders") == "1|after|5"
    assert sql("SELECT version FROM public.schema_version") == "2"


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
