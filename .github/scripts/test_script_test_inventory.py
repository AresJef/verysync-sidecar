"""Require complete and disjoint governance and private-interpreter test suites."""
import ast
from pathlib import Path
import shlex
import unittest

ROOT = Path(__file__).resolve().parent
STDLIB_TESTS = (
    "test_bounded_disk_full.py",
    "test_browser_linux_namespace.py",
    "test_calibrate_arm_core.py",
    "test_cargo_mips_std.py",
    "test_check_consumer_storage_order.py",
    "test_check_doc_snippets.py",
    "test_check_error_contracts.py",
    "test_check_host_consumers.py",
    "test_check_migration_reconciliation.py",
    "test_check_public_inputs.py",
    "test_check_repo_hygiene.py",
    "test_check_test_hygiene.py",
    "test_check_test_inventory.py",
    "test_consumer_harness.py",
    "test_control_candidate_compatibility.py",
    "test_guide_fences.py",
    "test_host_test_cargo.py",
    "test_inspect_incoming_admission.py",
    "test_libtest_verify.py",
    "test_macos_observer_activity.py",
    "test_management_test_service.py",
    "test_official_tracker_fixture.py",
    "test_owned_tcp_qos.py",
    "test_prepare_engine.py",
    "test_prepare_test_examples.py",
    "test_publish_github_release.py",
    "test_release_domains.py",
    "test_resource_collection.py",
    "test_resource_compilation_inputs.py",
    "test_resource_measurement_quality.py",
    "test_resource_preflight.py",
    "test_resource_report.py",
    "test_run_fast_checks.py",
    "test_run_isolated_engine_tests.py",
    "test_run_native_shard.py",
    "test_run_python_tests.py",
    "test_script_test_inventory.py",
    "test_storage_peer_observations.py",
    "test_upgrade_receipt_witness.py",
    "test_verify_owned_processes.py",
    "test_windows_browser_association_pilot.py",
    "test_windows_browser_runner.py",
)
VENV_TESTS = (
    ("venv_tests/test_ldap_tls_fixture.py", "actions/prepare-native-shard/action.yml"),
    ("venv_tests/test_management_tls.py", "actions/prepare-native-shard/action.yml"),
    ("venv_tests/test_sample_production_resources.py", "workflows/production-continuity-platform.yml"),
)


def cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item


class ScriptInventory(unittest.TestCase):
    def test_exact_coverage(self):
        files = [p.relative_to(ROOT.parent).as_posix() for p in ROOT.parent.rglob("test_*.py")]
        scripts = [*STDLIB_TESTS, *(name for name, _ in VENV_TESTS)]
        self.assertCountEqual(files, [*("scripts/" + name for name in scripts),
                                      "diagnostics/hyperv-wire/test_receive_headers.py",
                                      "resource-intel-bounds/test_gate.py"])
        self.assertFalse((ROOT / "venv_tests/__init__.py").exists())

    def test_stdlib_discovery(self):
        suite = unittest.TestLoader().discover(str(ROOT), pattern="test_*.py")
        modules = {case.__class__.__module__ for case in cases(suite)}
        self.assertEqual(modules, {Path(name).stem for name in STDLIB_TESTS})
        for name in STDLIB_TESTS:
            tree = ast.parse((ROOT / name).read_bytes())
            for handler in ast.walk(tree):
                if isinstance(handler, ast.ExceptHandler) and handler.type:
                    self.assertNotIn("ImportError", ast.unparse(handler.type), name)

    def check_private_command(self, source, name, interpreter):
        expected = [
            interpreter, "-B", ".github/scripts/run-python-tests.py",
            "--start-dir", ".github/scripts/venv_tests", "--pattern", Path(name).name,
        ]
        if interpreter == "$VERYSYNC_RESOURCE_TEST_PYTHON":
            expected.extend(["--allow-platform-skips", "--interpreter", interpreter])
        # Both jobs use literal bash blocks. Require a standalone discovery line.
        run_indent = None
        for line in source.splitlines():
            command = line.lstrip()
            if not command or command.startswith("#"):
                continue
            indent = len(line) - len(command)
            if run_indent is not None and indent <= run_indent:
                run_indent = None
            if command in ("run: |", "run: |-"):
                run_indent = indent
            elif run_indent is not None and indent == run_indent + 2:
                if command.startswith(f'"{interpreter}"') and shlex.split(command, comments=True) == expected:
                    return
        self.fail(f"missing active {interpreter} discovery for {name}")

    def test_private_jobs(self):
        for name, workflow in VENV_TESTS:
            interpreter = ("$VERYSYNC_STORAGE_TEST_PYTHON" if workflow.startswith("actions/")
                           else "$VERYSYNC_RESOURCE_TEST_PYTHON")
            self.check_private_command((ROOT.parent / workflow).read_text(), name, interpreter)

    def test_commented_discovery_is_inactive(self):
        name, workflow = VENV_TESTS[1]
        source = (ROOT.parent / workflow).read_text()
        commented = "\n".join(
            "# " + line if Path(name).name in line else line for line in source.splitlines()
        )
        self.assertNotEqual(source, commented)
        with self.assertRaises(AssertionError):
            self.check_private_command(commented, name, "$VERYSYNC_STORAGE_TEST_PYTHON")
