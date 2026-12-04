import contextlib
import io
import subprocess
import unittest
from unittest.mock import patch

from fixture_tests import run_ignored_test


class CargoFixtureTests(unittest.TestCase):
    command = ["cargo", "test", "--lib"]
    name = "journey::saves_original_result"

    def run_case(self, stdout, returncode=0):
        with (
            patch("fixture_tests.subprocess.run", return_value=subprocess.CompletedProcess(
                self.command, returncode, stdout
            )) as runner,
            contextlib.redirect_stdout(io.StringIO()) as emitted,
        ):
            run_ignored_test(self.command, self.name, env={}, timeout=3)
        self.assertEqual(emitted.getvalue(), stdout)
        runner.assert_called_once()
        arguments = runner.call_args.args[0]
        self.assertEqual(arguments[:arguments.index("--")], [*self.command, self.name])
        self.assertIn("--ignored", arguments)
        self.assertIn("--exact", arguments)

    def test_selected_fixture_passes(self):
        self.run_case(f"running 1 test\ntest {self.name} ... ok\n")

    def test_zero_selected_tests_are_an_error_even_when_cargo_succeeds(self):
        with self.assertRaisesRegex(RuntimeError, self.name):
            self.run_case("running 0 tests\ntest result: ok. 0 passed; 0 failed\n")

    def test_only_one_pass_of_the_selected_test_counts(self):
        for report in (
            f"test {self.name} ... ignored\n",
            "test another::case ... ok\n",
            f"test {self.name} ... ok\n" * 2,
        ):
            with self.subTest(report=report), self.assertRaisesRegex(RuntimeError, self.name):
                self.run_case(report)

    def test_cargo_failure_is_not_hidden_by_a_pass_marker(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_case(f"test {self.name} ... ok\n", returncode=101)

    def test_timeout_retains_the_fixture_output(self):
        expected = "running 1 test\n"
        for output in (expected, expected.encode()):
            with (
                self.subTest(output=output),
                patch("fixture_tests.subprocess.run", side_effect=subprocess.TimeoutExpired(
                    self.command, timeout=3, output=output
                )),
                contextlib.redirect_stdout(io.StringIO()) as emitted,
                self.assertRaises(subprocess.TimeoutExpired),
            ):
                run_ignored_test(self.command, self.name, env={}, timeout=3)
            self.assertEqual(emitted.getvalue(), expected)
