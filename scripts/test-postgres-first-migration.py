"""Provision an isolated TLS PostgreSQL fixture and run the adapter journey."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from fixture_tests import run_ignored_test


# What runs without a case option.
FIRST_CASE = "first-migration"
# The long ones come first, so that they do not run alone at the end of --cases.
CASES = ("cli-journey", "sql-files-cli", "sql-rows-cli", "sql-baseline-cli", "squash-cli", "atomic-cli",
         "scenario-cli", "scope-cli", "sql-files", "scope-removal-cli", "apply-cli", "adoption",
         "scope-removal", "inspection", "bootstrap", "adopt-existing", "script", "rewrite", "adapter-cli")

# The longest pinned journey takes about 5 minutes on a hosted Linux runner
# and over 7 on slow ones; the job's own limit still bounds a hang.
PINNED_JOURNEY_TIMEOUT = 900
# Optimized builds can use most of the former eight-minute cap on hosted Intel Macs.
FIXTURE_BUILD_TIMEOUT = 900

# What an earlier tool left at version 100. A new database starts from its dump.
DUMPED_SCHEMA = """
CREATE ROLE report_reader;
CREATE TYPE mood AS ENUM ('calm', 'busy');
CREATE TABLE customers (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  email text NOT NULL UNIQUE, state mood DEFAULT 'calm');
CREATE TABLE orders (id serial PRIMARY KEY, dropped integer,
  customer bigint NOT NULL REFERENCES customers ON DELETE CASCADE,
  total numeric(12, 2) CHECK (total >= 0), placed timestamptz DEFAULT now());
ALTER TABLE orders DROP COLUMN dropped;
CREATE INDEX customers_email ON customers USING gin (email gin_trgm_ops);
CREATE INDEX orders_placed ON orders (placed DESC) WHERE total > 0;
CREATE VIEW totals AS SELECT customer, sum(total) AS total FROM orders GROUP BY customer;
CREATE FUNCTION spent(who bigint) RETURNS numeric LANGUAGE sql STABLE
  BEGIN ATOMIC SELECT total FROM totals WHERE customer = who; END;
CREATE FUNCTION place() RETURNS trigger LANGUAGE plpgsql
  AS $$BEGIN NEW.placed := now(); -- the time; of the update
  RETURN NEW; END$$;
CREATE TRIGGER orders_place BEFORE UPDATE ON orders FOR EACH ROW EXECUTE FUNCTION place();
ALTER TABLE customers ENABLE ROW LEVEL SECURITY;
CREATE POLICY visible ON customers FOR SELECT TO report_reader USING (state <> 'busy');
COMMENT ON TABLE orders IS 'one line; it''s
and another';
GRANT SELECT (id, placed) ON orders TO report_reader;
REVOKE ALL ON FUNCTION place() FROM PUBLIC;
"""
# The history that tool kept: the one row of tern, or a row for each file with
# the digest of the text the journey writes as version 100.
ONE_ROW = """
CREATE TABLE schema_version (version integer NOT NULL);
INSERT INTO schema_version VALUES (100);
"""
# What the application reads. The tool leaves it to its own wrapper.
RELEASE = """
CREATE TABLE app_release (name text NOT NULL);
INSERT INTO app_release VALUES ('100');
"""
ROW_PER_FILE = """
CREATE TABLE schema_version (version integer PRIMARY KEY, file_sha256 text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now());
INSERT INTO schema_version (version, file_sha256)
  VALUES (100, encode(sha256(convert_to(E'SELECT ''in the dump'';\\n', 'UTF8')), 'hex'));
"""


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=30, **kwargs)


def capture(args):
    return run(args, text=True, stdout=subprocess.PIPE).stdout.strip()


def permit_postgres_fixture_user(directory):
    if os.name != "nt":
        return
    # initdb and pg_ctl drop the Administrators group from the Windows token.
    run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", r"""
$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($user)
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in @($user, $system)) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $acl.AddAccessRule($rule)
}
[IO.Directory]::SetAccessControl($env:MIGRA_PG_FIXTURE_ROOT, $acl)
"""], env=os.environ | {"MIGRA_PG_FIXTURE_ROOT": str(directory)})


def make_tls(directory):
    def openssl(*args):
        process = subprocess.run(
            ["openssl", *args],
            cwd=directory,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
        )
        if process.returncode:
            raise RuntimeError(f"OpenSSL fixture command {args[0]} failed. {process.stderr[-2000:]}")

    openssl(
        "req", "-batch", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
        "-subj", "/CN=Migra test CA", "-keyout", "ca.key", "-out", "ca.pem",
        "-set_serial", f"0x01{secrets.token_hex(12)}",
        "-addext", "basicConstraints=critical,CA:TRUE",
    )
    openssl(
        "req", "-batch", "-new", "-newkey", "rsa:2048", "-nodes",
        "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr",
    )
    (directory / "server-extensions.conf").write_text("subjectAltName = DNS:localhost\n", encoding="ascii")
    openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "2", "-extfile", "server-extensions.conf",
        "-out", "server.pem",
    )
    openssl("x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der")
    (directory / "ca.key").unlink()


def wait_for_postgres(container):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        result = subprocess.run(
            ["docker", "exec", container, "pg_isready", "-h", "127.0.0.1",
             "-U", "migra_fixture", "-d", "migra_fixture"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )
        if result.returncode == 0:
            return
        time.sleep(0.2)
    raise RuntimeError("Isolated PostgreSQL server did not become ready")


def copy_pinned_cli(cli, directory):
    native = directory / ("fixture-migra.exe" if os.name == "nt" else "fixture-migra")
    shutil.copyfile(cli, native)
    native.chmod(0o700)
    return str(native)


@contextmanager
def hosted_postgres(directory, bin_dir, password):
    def binary(name):
        return bin_dir / (name + (".exe" if os.name == "nt" else ""))

    data = directory / "database"
    run([binary("initdb"), "-D", data, "--locale=C", "--encoding=UTF8",
         "--auth=scram-sha-256", "--username=migra_fixture", "--pwfile", password],
        stdout=subprocess.DEVNULL)
    with socket.socket() as port_probe:
        port_probe.bind(("127.0.0.1", 0))
        port = port_probe.getsockname()[1]
    port = str(port)
    client = os.environ | {
        "PGHOST": "127.0.0.1", "PGHOSTADDR": "127.0.0.1", "PGPORT": port,
        "PGPASSWORD": password.read_text(encoding="ascii"),
        "PGSSLMODE": "require", "PGCONNECT_TIMEOUT": "5",
    }

    def execute(name, *args):
        return run([binary(name), *args], env=client, text=True, stdout=subprocess.PIPE).stdout

    log = directory / "postgres.log"
    shutil.copyfile(directory / "server.pem", data / "server.crt")
    key = data / "server.key"
    shutil.copyfile(directory / "server.key", key)
    key.chmod(0o600)
    with (data / "postgresql.conf").open("a", encoding="ascii") as config:
        config.write(f"\nport = {port}\nlisten_addresses = '127.0.0.1'\nssl = on\n")
        if os.name != "nt":
            config.write("unix_socket_directories = ''\n")
    try:
        try:
            run([binary("pg_ctl"), "start", "-D", data, "-l", log, "-w", "-t", "25"],
                stdout=subprocess.DEVNULL)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            details = log.read_text(encoding="utf-8", errors="replace")[-4000:] if log.is_file() else ""
            raise RuntimeError(f"Native PostgreSQL fixture failed to start. {details}") from error
        identity = run([binary("psql"), "-XAt", "-U", "migra_fixture", "-d", "postgres",
                        "-c", "SHOW data_directory"], env=client, text=True, stdout=subprocess.PIPE)
        if Path(identity.stdout.strip()).resolve() != data.resolve():
            raise RuntimeError("The listening PostgreSQL is outside the disposable fixture")
        execute("createdb", "-U", "migra_fixture", "migra_fixture")
        yield f"127.0.0.1:{port}", execute
    finally:
        if (data / "postmaster.pid").exists():
            run([binary("pg_ctl"), "stop", "-D", data, "-m", "fast", "-w", "-t", "10"],
                stdout=subprocess.DEVNULL)


@contextmanager
def docker_postgres(directory, major):
    image = capture(["docker", "image", "inspect", f"postgres:{major}-alpine", "--format", "{{.Id}}"])
    container = "migra-test-" + secrets.token_hex(12)
    try:
        capture([
            "docker", "run", "--detach", "--rm", "--pull", "never",
            "--name", container, "--publish", "127.0.0.1::5432",
            "--mount", f"type=bind,source={directory},target=/fixture,readonly",
            "--env", "POSTGRES_USER=migra_fixture",
            "--env", "POSTGRES_DB=migra_fixture",
            "--env", "POSTGRES_PASSWORD_FILE=/fixture/password",
            "--env", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
            "--entrypoint", "sh", image, "-ec",
            "install -o postgres -g postgres -m 600 /fixture/server.key /tmp/server.key;"
            "install -o postgres -g postgres -m 644 /fixture/server.pem /tmp/server.pem;"
            "exec docker-entrypoint.sh postgres -c ssl=on"
            " -c ssl_cert_file=/tmp/server.pem -c ssl_key_file=/tmp/server.key",
        ])
        wait_for_postgres(container)
        bindings = json.loads(capture([
            "docker", "inspect", "--format",
            '{{json (index .NetworkSettings.Ports "5432/tcp")}}', container,
        ]))
        if len(bindings) != 1 or bindings[0]["HostIp"] != "127.0.0.1":
            raise RuntimeError("Fixture must have one loopback-only binding")

        def execute(name, *args):
            return run(["docker", "exec", container, name, *args], text=True, stdout=subprocess.PIPE).stdout

        yield "127.0.0.1:" + bindings[0]["HostPort"], execute
    finally:
        live = subprocess.run(
            ["docker", "container", "inspect", container],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
        )
        if live.returncode == 0:
            run(["docker", "stop", "--time", "5", container], stdout=subprocess.DEVNULL)


def run_cases(names, options):
    """Run several cases at once, each in its own process with its own server."""
    script = [sys.executable, __file__, "--major", str(options.major)]
    if options.native_bin:
        script += ["--native-bin", str(options.native_bin)]
    commands = {name: [*script, *([] if name == FIRST_CASE else [f"--{name}"])] for name in names}
    # A case that waits for another one's build would use up its own time limit.
    for command in commands.values():
        subprocess.run([*command, "--build-only"], check=True)

    def run_case(name):
        began = time.monotonic()
        result = subprocess.run(commands[name], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return name, result, time.monotonic() - began

    failed = []
    with ThreadPoolExecutor(options.jobs) as pool:
        for name, result, seconds in pool.map(run_case, names):
            outcome = "failed" if result.returncode else "passed"
            print(f"--- {name} {outcome} in {seconds:.0f}s", flush=True)
            if result.returncode:
                failed.append(name)
                sys.stdout.buffer.write(result.stdout)
                sys.stdout.buffer.flush()
    if failed:
        sys.exit(f"Cases failed: {', '.join(failed)}")


def main():
    parser = argparse.ArgumentParser()
    cases = parser.add_mutually_exclusive_group()
    for case in CASES:
        cases.add_argument(f"--{case}", action="store_true")
    cases.add_argument("--cases", nargs="+", choices=("all", FIRST_CASE, *CASES), metavar="CASE",
                       help="Run these cases at the same time; all stands for every case that needs a server")
    parser.add_argument("--jobs", type=int, default=4, help="How many --cases run at the same time")
    parser.add_argument("--build-only", action="store_true", help="Build what the case needs and stop")
    parser.add_argument("--major", type=int, choices=(17, 18), default=18)
    parser.add_argument("--native-bin", type=Path, help="Use these PostgreSQL binaries in place of Docker")
    options = parser.parse_args()
    if options.cases:
        everything = [FIRST_CASE, *(case for case in CASES if case != "adapter-cli")]
        return run_cases(everything if "all" in options.cases else options.cases, options)
    test = "schema_effect_and_original_result_survive_new_sessions"
    if options.inspection:
        test = "inspection::observe_explicit_targets_without_creating_authority"
    elif options.bootstrap:
        test = "inspection::bootstrap_requires_the_current_explicit_binding_and_permission"
    elif options.adopt_existing:
        test = "inspection::adoption::adoption_reads_schema_and_ledgers_and_refuses_drift"
    elif options.script:
        test = "script::split_statements_run_one_at_a_time"
    elif options.sql_files:
        test = "inspection::sql_files::files_run_with_their_record_or_leave_nothing"
    elif options.rewrite:
        test = "bootstrap_rewrite::folded_empty_table_has_the_same_order_types_nullability_and_owner"
    command = [
        "cargo", "test", "--locked", "-p", "migra-adapter-postgres",
        "--features", "native-crypto", "--test", "first_migration",
    ]
    dumped = options.sql_baseline_cli or options.sql_rows_cli
    pinned = options.cli_journey or options.sql_files_cli or dumped or options.adapter_cli or options.scope_cli or options.scope_removal_cli or options.atomic_cli or options.squash_cli or options.scenario_cli
    if options.apply_cli or options.adoption or options.scope_removal or pinned:
        test = (
            "apply_command::tests::journey::pinned_cli_retains_first_plan_and_run"
            if options.cli_journey
            else "apply_command::tests::journey::pinned_cli_continues_the_files_of_an_earlier_tool"
            if options.sql_files_cli
            else "apply_command::tests::journey::pinned_cli_starts_an_empty_schema_from_a_dump"
            if options.sql_baseline_cli
            else "apply_command::tests::journey::pinned_cli_keeps_a_row_for_each_file"
            if options.sql_rows_cli
            else "apply_command::tests::journey::pinned_cli_registers_a_disjoint_scope"
            if options.scope_cli
            else "apply_command::tests::journey::pinned_cli_releases_an_unused_scope_member"
            if options.scope_removal_cli
            else "apply_command::tests::journey::pinned_cli_commits_a_table_pair_as_one_atomic_effect"
            if options.atomic_cli
            else "apply_command::tests::journey::pinned_cli_preserves_published_squash_lineage"
            if options.squash_cli
            else "apply_command::tests::journey::pinned_cli_runs_an_owned_forward_scenario"
            if options.scenario_cli
            else "apply_command::tests::journey::pinned_fixture_admits_locked_builtin_adapter_bundle"
            if options.adapter_cli
            else "apply_command::tests::metadata_adoption_reuses_the_guarded_original"
            if options.adoption
            else "apply_command::tests::scope_removal_checks_current_empty_members_under_guard"
            if options.scope_removal
            else "apply_command::tests::foreground_dispatch_replays_original_guarded_table_receipt"
        )
        command = [
            "cargo", "test", "--locked", "-p", "migra-cli",
            "--features", "bundled-sqlite", "--lib",
        ]
    cli = None
    if pinned:
        products = ["--bin", "migra"]
        if options.adapter_cli:
            products += ["--example", "stdio-adapter-fixture"]
        # The journeys copy these executables into budgeted local stores
        # (`lock.running-image`, artifact export); debug info alone exceeds them.
        build = subprocess.run(
            ["cargo", "build", "--locked", "-p", "migra-cli", "--features", "bundled-sqlite",
             *products, "--message-format=json"],
            check=True, stdout=subprocess.PIPE, text=True, timeout=FIXTURE_BUILD_TIMEOUT,
            env=os.environ | {"CARGO_PROFILE_DEV_STRIP": "debuginfo"},
        )
        candidates = {
            event["target"]["name"]: event["executable"] for line in build.stdout.splitlines()
            if (event := json.loads(line)).get("reason") == "compiler-artifact"
            and event.get("executable")
            and event["target"]["kind"] in (["bin"], ["example"])
        }
        cli = candidates["migra"]
    subprocess.run([*command, "--no-run"], timeout=FIXTURE_BUILD_TIMEOUT, check=True)
    if options.build_only:
        return
    if options.adapter_cli:
        external = "apply_command::tests::journey::pinned_fixture_inspects_and_compiles_with_a_locked_stdio_adapter"
        for journey in (test, external):
            with tempfile.TemporaryDirectory(prefix="migra-adapter-fixture-") as tmp:
                env = os.environ | {
                    "MIGRA_PG_FIXTURE_ADDRESS": "127.0.0.1:1",
                    "MIGRA_PG_FIXTURE_FILES": str(Path(tmp).resolve()),
                    "MIGRA_PG_FIXTURE_MAJOR": str(options.major),
                    "MIGRA_JOURNEY_CLI": copy_pinned_cli(cli, Path(tmp)),
                    "MIGRA_STDIO_FIXTURE_IMAGE": candidates["stdio-adapter-fixture"],
                }
                run_ignored_test(command, journey, env=env, timeout=PINNED_JOURNEY_TIMEOUT)
        return
    with tempfile.TemporaryDirectory(prefix="migra-first-postgres-") as tmp:
        directory = Path(tmp).resolve()
        permit_postgres_fixture_user(directory)
        make_tls(directory)
        password = directory / "password"
        password.touch(mode=0o600)
        password.write_text(secrets.token_hex(32), encoding="ascii")
        backend = (hosted_postgres(directory, options.native_bin.resolve(), password)
                   if options.native_bin else docker_postgres(directory, options.major))
        with backend as (address, execute):
            if options.scope_removal_cli:
                execute("psql", "-U", "migra_fixture", "-d", "migra_fixture", "-v", "ON_ERROR_STOP=1", "-c",
                        "CREATE SCHEMA unused_fixture_scope")
            if options.cli_journey or dumped or options.squash_cli or options.scenario_cli or options.atomic_cli:
                execute("createdb", "-U", "migra_fixture", "migra_second_fixture")
            if dumped:
                left = DUMPED_SCHEMA + RELEASE + (ROW_PER_FILE if options.sql_rows_cli else ONE_ROW)
                execute("psql", "-U", "migra_fixture", "-d", "migra_fixture", "-v", "ON_ERROR_STOP=1", "-c",
                        "CREATE EXTENSION pg_trgm;" + left)
                (directory / "dump.sql").write_text(
                    execute("pg_dump", "-U", "migra_fixture", "-d", "migra_fixture", "--schema-only",
                            "--schema=public", "--extension=*"),
                    encoding="utf-8", newline="\n",
                )
            if options.scenario_cli or options.atomic_cli:
                execute("psql", "-U", "migra_fixture", "-d", "migra_second_fixture", "-v", "ON_ERROR_STOP=1", "-c",
                        "REVOKE CONNECT ON DATABASE migra_second_fixture FROM PUBLIC")
            env = os.environ | {
                "MIGRA_PG_FIXTURE_ADDRESS": address,
                "MIGRA_PG_FIXTURE_FILES": str(directory),
                "MIGRA_PG_FIXTURE_MAJOR": str(options.major),
            }
            if cli is not None:
                env["MIGRA_JOURNEY_CLI"] = copy_pinned_cli(cli, directory)
            run_ignored_test(
                command, test,
                env=env,
                timeout=PINNED_JOURNEY_TIMEOUT if pinned else 60,
            )


if __name__ == "__main__":
    main()
