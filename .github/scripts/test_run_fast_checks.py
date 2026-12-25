"""Check target inference, offline execution and exit propagation."""
from importlib import import_module
import io
import subprocess
import unittest
from unittest.mock import patch

from test_check_test_hygiene import check_linked_helpers
from test_libtest_verify import log

fast = import_module("run-fast-checks")


class FastChecks(unittest.TestCase):
    def test_linked_helpers(self):
        check_linked_helpers(self, "run-fast-checks.py", ("libtest_verify.py",), "guards")

    def test_hygiene_runs_before_other_guards_and_discovery(self):
        with patch.object(fast.subprocess, "run") as run:
            fast.guards()
        scripts = [call.args[0][3].name for call in run.call_args_list]
        self.assertEqual(scripts[0], "check-test-hygiene.py")
        self.assertCountEqual(scripts[1:], ["check-test-inventory.py", "check-repo-hygiene.py", "run-python-tests.py"])

    def test_counts_only_explicit_cargo_targets(self):
        for command, count, doc in (
            ("cargo +1.99.1 test --lib --test a --test b -- --test-threads=1", 3, False),
            ("cargo test --example demo --locked", 1, False),
            ("cargo test --doc --features download", 1, True),
        ):
            self.assertEqual(fast.cargo_targets(command.split()), (count, doc))
        for command in ("cargo test", "cargo build --lib", "cargo test --lib --lib",
                        "cargo test --test", "cargo test --doc --test a", "cargo test -- --lib"):
            with self.assertRaises(ValueError):
                fast.cargo_targets(command.split())

    def test_offline_before_libtest_and_separate_compiler_diagnostics(self):
        argv = ["fast", "cargo", "--", "cargo", "test", "--lib", "--test", "a", "--", "--test-threads=1"]
        result = subprocess.CompletedProcess([], 0, stdout=log(["a"]) + log(["b"]), stderr=log(["extra"]))
        with patch.object(fast.sys, "argv", argv), patch.object(fast.sys, "stdout", io.StringIO()), \
                patch.object(fast.subprocess, "run", return_value=result) as run:
            self.assertEqual(fast.main(), 0)
            self.assertEqual(run.call_args.args[0][-3:], ["--offline", "--", "--test-threads=1"])
            self.assertNotEqual(run.call_args.kwargs.get("stderr"), subprocess.STDOUT)
            result.stdout = log(["a"])
            with self.assertRaises(ValueError):
                fast.main()
            result.returncode = 7
            self.assertEqual(fast.main(), 7)

    def test_local_runs_clear_fixture_and_package_inputs(self):
        keys = {
            "VERYSYNC_RECEIPT_TEST_STORE", "VERYSYNC_RECEIPT_TEST_ID",
            "VERYSYNC_LAUNCHER_FIXTURE_MODE", "VERYSYNC_LAUNCHER_FIXTURE_ROOT",
            "VERYSYNC_CACHE_PERSISTENT_TEST_ROOT", "VERYSYNC_CACHE_PERSISTENT_TEST_EXE",
            "VERYSYNC_CACHE_PERSISTENT_TEST_SHA256", "VERYSYNC_STAGE_PROCESS_TEST_ROOT",
            "VERYSYNC_TEST_PREVIEW_EXAMPLE", "VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE",
        }
        with patch.dict(fast.os.environ, dict.fromkeys(keys, "unexpected")), patch.object(fast, "guards"), \
                patch.object(fast.subprocess, "run") as run:
            fast.local(["1.99.1"])
            self.assertTrue(run.called)
            for call in run.call_args_list:
                self.assertFalse(keys.intersection(call.kwargs["env"]))
