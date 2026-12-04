"""Run one named Cargo fixture and require evidence that it actually passed."""

import subprocess


def run_ignored_test(command, test, *, env, timeout):
    try:
        result = subprocess.run(
            [*command, test, "--", "--ignored", "--exact", "--format", "pretty", "--color", "never"],
            env=env, timeout=timeout, stdout=subprocess.PIPE, text=True,
        )
    except subprocess.TimeoutExpired as failure:
        output = failure.stdout
        if isinstance(output, bytes):
            output = output.decode(errors="replace")
        if output:
            print(output, end="", flush=True)
        raise
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    if result.stdout.splitlines().count(f"test {test} ... ok") != 1:
        raise RuntimeError(f"Expected Cargo fixture to pass exactly once: {test}")
