"""Check target inference, offline execution and exit propagation."""
from importlib import import_module
import io
from pathlib import Path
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
        self.assertCountEqual(scripts[1:], ["check-test-inventory.py", "check-repo-hygiene.py", "run-python-tests.py",
                                            "check-public-inputs.py", "check-error-contracts.py"])

    def test_guards_share_one_index_and_require_error_docs_by_default(self):
        with patch.object(fast.subprocess, "run") as run:
            fast.guards()
        commands = {call.args[0][3].name: call.args[0] for call in run.call_args_list}
        export = commands["check-public-inputs.py"]
        contracts = commands["check-error-contracts.py"]
        self.assertEqual(contracts[4:], ["--index", export[export.index("--export-index") + 1]])

    def test_host_dispatch_is_explicit_and_runs_once(self):
        archive = Path("..") / "published.crate"
        for mode, flags, version in (("hosts", [], "1.89.0"), ("hosts", ["--toolchain", "1.99.1"], "1.99.1"),
                                     ("local", [], "1.89.0")):
            argv = ["fast", mode, *flags, "--candidate", "candidate.crate", "--identity", "package.json",
                    "--baseline", str(archive)]
            with self.subTest(mode=mode, flags=flags), patch.object(fast.sys, "argv", argv), \
                    patch.object(fast, "local") as local, patch.object(fast.subprocess, "run") as run:
                fast.main()
                run.assert_called_once_with(
                    [fast.sys.executable, "-B", "-S", fast.SCRIPTS / "check-host-consumers.py",
                     "--toolchain", version, "--candidate", Path("candidate.crate").absolute(),
                     "--identity", Path("package.json").absolute(), "--baseline", archive.absolute()], cwd=fast.ROOT, check=True)
                if mode == "local":
                    local.assert_called_once_with(fast.VERSIONS)
                else:
                    local.assert_not_called()

    def test_host_inputs_require_a_candidate_pair(self):
        candidate = ["--candidate", "candidate.crate"]
        identity = ["--identity", "package.json"]
        baseline = ["--baseline", "published.crate"]
        for mode in ("hosts", "local"):
            argv = ["fast", mode]
            with patch.object(fast.sys, "argv", argv + candidate + identity), \
                    patch.object(fast, "local"), patch.object(fast.subprocess, "run") as run:
                fast.main()
                run.assert_called_once_with(
                    [fast.sys.executable, "-B", "-S", fast.SCRIPTS / "check-host-consumers.py",
                     "--toolchain", "1.89.0", "--candidate", Path(candidate[1]).absolute(),
                     "--identity", Path(identity[1]).absolute()], cwd=fast.ROOT, check=True)
            for flags in (baseline, candidate, identity, baseline + identity, baseline + candidate):
                with self.subTest(mode=mode, flags=flags), patch.object(fast.sys, "argv", argv + flags), \
                        patch.object(fast.sys, "stderr", io.StringIO()), patch.object(fast, "local") as local, \
                        patch.object(fast.subprocess, "run") as run, self.assertRaises(SystemExit) as error:
                    fast.main()
                self.assertEqual(error.exception.code, 2)
                run.assert_not_called()
                local.assert_not_called()

    def test_plain_local_never_dispatches_hosts(self):
        with patch.object(fast.sys, "argv", ["fast", "local"]), patch.object(fast, "guards"), \
                patch.object(fast.subprocess, "run") as run:
            fast.main()
            self.assertTrue(run.called)
            for call in run.call_args_list:
                self.assertIn("cargo", call.args[0])
                self.assertNotIn("--baseline", call.args[0])

    def test_hosts_rejects_missing_pair_at_parse_time(self):
        for extra in ([], ["--baseline", str(fast.ROOT / "Cargo.toml")]):
            with self.subTest(extra=extra):
                result = subprocess.run([fast.sys.executable, "-B", "-S", fast.__file__, "hosts", *extra],
                                        cwd=fast.ROOT, capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"--candidate", result.stderr)
                self.assertIn(b"--identity", result.stderr)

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

    def test_required_case_in_multi_target_suite(self):
        argv = ["fast", "cargo", "--expect-test", "validation", "--", "cargo", "test", "--lib", "--test", "input"]
        result = subprocess.CompletedProcess([], 0, stdout=log(["library"]) + log(["validation"]))
        with patch.object(fast.sys, "argv", argv), patch.object(fast.sys, "stdout", io.StringIO()), \
                patch.object(fast.subprocess, "run", return_value=result):
            self.assertEqual(fast.main(), 0)
            result.stdout = log(["library"]) + log(["different"])
            with self.assertRaisesRegex(ValueError, "validation"):
                fast.main()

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
