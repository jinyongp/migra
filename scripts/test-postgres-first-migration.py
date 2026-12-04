"""Provision an isolated TLS PostgreSQL fixture and run the adapter journey."""

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=30, **kwargs)


def capture(args):
    return run(args, text=True, stdout=subprocess.PIPE).stdout.strip()


def make_tls(directory):
    def openssl(*args):
        run(
            ["openssl", *args],
            cwd=directory,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    openssl(
        "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "2",
        "-subj", "/CN=Migra test CA", "-keyout", "ca.key", "-out", "ca.pem",
        "-addext", "basicConstraints=critical,CA:TRUE",
    )
    openssl(
        "req", "-new", "-newkey", "rsa:2048", "-noenc",
        "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr",
        "-addext", "subjectAltName=DNS:localhost",
    )
    openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "2", "-copy_extensions", "copy",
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


def copy_signed_cli(cli, directory):
    native = directory / "fixture-migra"
    shutil.copyfile(cli, native)
    native.chmod(0o700)
    return str(native)


def main():
    parser = argparse.ArgumentParser()
    cases = parser.add_mutually_exclusive_group()
    cases.add_argument("--inspection", action="store_true")
    cases.add_argument("--bootstrap", action="store_true")
    cases.add_argument("--apply-cli", action="store_true")
    cases.add_argument("--adoption", action="store_true")
    cases.add_argument("--cli-journey", action="store_true")
    cases.add_argument("--scope-cli", action="store_true")
    cases.add_argument("--scope-removal", action="store_true")
    cases.add_argument("--scope-removal-cli", action="store_true")
    cases.add_argument("--atomic-cli", action="store_true")
    cases.add_argument("--squash-cli", action="store_true")
    cases.add_argument("--rewrite", action="store_true")
    cases.add_argument("--scenario-cli", action="store_true")
    cases.add_argument("--adapter-cli", action="store_true")
    parser.add_argument("--major", type=int, choices=(17, 18), default=18)
    options = parser.parse_args()
    test = "schema_effect_and_original_result_survive_new_sessions"
    if options.inspection:
        test = "inspection::observe_explicit_targets_without_creating_authority"
    elif options.bootstrap:
        test = "inspection::bootstrap_requires_the_current_explicit_binding_and_permission"
    elif options.rewrite:
        test = "bootstrap_rewrite::folded_empty_table_has_the_same_order_types_nullability_and_owner"
    command = [
        "cargo", "test", "--locked", "-p", "migra-adapter-postgres",
        "--features", "native-crypto", "--test", "first_migration",
    ]
    signed = options.cli_journey or options.adapter_cli or options.scope_cli or options.scope_removal_cli or options.atomic_cli or options.squash_cli or options.scenario_cli
    if options.apply_cli or options.adoption or options.scope_removal or signed:
        test = (
            "apply_command::tests::journey::signed_cli_retains_first_plan_and_run"
            if options.cli_journey
            else "apply_command::tests::journey::signed_cli_registers_a_disjoint_scope"
            if options.scope_cli
            else "apply_command::tests::journey::signed_cli_releases_an_unused_scope_member"
            if options.scope_removal_cli
            else "apply_command::tests::journey::signed_cli_commits_a_table_pair_as_one_atomic_effect"
            if options.atomic_cli
            else "apply_command::tests::journey::signed_cli_preserves_published_squash_lineage"
            if options.squash_cli
            else "apply_command::tests::journey::signed_cli_runs_an_owned_forward_scenario"
            if options.scenario_cli
            else "apply_command::tests::journey::signed_fixture_admits_locked_builtin_adapter_bundle"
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
    if signed:
        build = subprocess.run(
            ["cargo", "build", "--locked", "-p", "migra-cli", "--features", "bundled-sqlite",
             "--bin", "migra", "--message-format=json"],
            check=True, stdout=subprocess.PIPE, text=True, timeout=480,
        )
        candidates = [
            event["executable"] for line in build.stdout.splitlines()
            if (event := json.loads(line)).get("reason") == "compiler-artifact"
            and event.get("executable")
            and event["target"]["name"] == "migra"
            and event["target"]["kind"] == ["bin"]
        ]
        if len(candidates) != 1:
            raise RuntimeError("expected one built migra CLI")
        cli = candidates[0]
    subprocess.run([*command, "--no-run"], timeout=480, check=True)
    if options.adapter_cli:
        external = "apply_command::tests::journey::signed_fixture_inspects_and_compiles_with_a_locked_stdio_adapter"
        for journey in (test, external):
            with tempfile.TemporaryDirectory(prefix="migra-adapter-fixture-") as tmp:
                env = os.environ | {
                    "MIGRA_PG_FIXTURE_ADDRESS": "127.0.0.1:1",
                    "MIGRA_PG_FIXTURE_FILES": str(Path(tmp).resolve()),
                    "MIGRA_PG_FIXTURE_MAJOR": str(options.major),
                    "MIGRA_JOURNEY_CLI": copy_signed_cli(cli, Path(tmp)),
                }
                subprocess.run([*command, journey, "--", "--ignored", "--exact"],
                               env=env, timeout=120, check=True)
        return
    image = capture(
        ["docker", "image", "inspect", f"postgres:{options.major}-alpine", "--format", "{{.Id}}"]
    )
    with tempfile.TemporaryDirectory(prefix="migra-first-postgres-") as tmp:
        directory = Path(tmp).resolve()
        make_tls(directory)
        password = directory / "password"
        password.touch(mode=0o600)
        password.write_text(secrets.token_hex(32), encoding="ascii")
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
            if options.scope_removal_cli:
                run(["docker", "exec", container, "psql", "-U", "migra_fixture",
                     "-d", "migra_fixture", "-v", "ON_ERROR_STOP=1", "-c",
                     "CREATE SCHEMA unused_fixture_scope"])
            if options.cli_journey or options.squash_cli or options.scenario_cli or options.atomic_cli:
                run(["docker", "exec", container, "createdb", "-U", "migra_fixture", "migra_second_fixture"])
            if options.scenario_cli or options.atomic_cli:
                run(["docker", "exec", container, "psql", "-U", "migra_fixture",
                     "-d", "migra_second_fixture", "-v", "ON_ERROR_STOP=1", "-c",
                     "REVOKE CONNECT ON DATABASE migra_second_fixture FROM PUBLIC"])
            bindings = json.loads(capture([
                "docker", "inspect", "--format",
                '{{json (index .NetworkSettings.Ports "5432/tcp")}}', container,
            ]))
            if len(bindings) != 1 or bindings[0]["HostIp"] != "127.0.0.1":
                raise RuntimeError("Fixture must have one loopback-only binding")
            env = os.environ | {
                "MIGRA_PG_FIXTURE_ADDRESS": "127.0.0.1:" + bindings[0]["HostPort"],
                "MIGRA_PG_FIXTURE_FILES": str(directory),
                "MIGRA_PG_FIXTURE_MAJOR": str(options.major),
            }
            if cli is not None:
                env["MIGRA_JOURNEY_CLI"] = copy_signed_cli(cli, directory)
            subprocess.run(
                [*command, test, "--", "--ignored", "--exact"],
                env=env,
                timeout=(
                    # Hosted runners reached 358s for the full journey and 116s for
                    # a short signed journey. The scope test hit its 150s deadline.
                    450 if options.cli_journey else
                    210 if options.scope_cli or options.scope_removal_cli or options.atomic_cli else
                    180 if options.squash_cli or options.scenario_cli else 60
                ),
                check=True,
            )
        finally:
            live = subprocess.run(
                ["docker", "container", "inspect", container],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
            )
            if live.returncode == 0:
                run(["docker", "stop", "--time", "5", container], stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
