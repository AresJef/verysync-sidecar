"""Require complete and disjoint governance and private-interpreter test suites."""
import ast
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent
STDLIB_TESTS = (
    "test_bounded_disk_full.py",
    "test_browser_linux_namespace.py",
    "test_calibrate_arm_core.py",
    "test_cargo_mips_std.py",
    "test_check_consumer_storage_order.py",
    "test_check_doc_snippets.py",
    "test_check_migration_reconciliation.py",
    "test_check_repo_hygiene.py",
    "test_control_candidate_compatibility.py",
    "test_host_test_cargo.py",
    "test_inspect_incoming_admission.py",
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
    "test_run_isolated_engine_tests.py",
    "test_run_native_shard.py",
    "test_script_test_inventory.py",
    "test_storage_peer_observations.py",
    "test_summarize_ci_timings.py",
    "test_upgrade_receipt_witness.py",
    "test_verify_owned_processes.py",
    "test_windows_browser_association_pilot.py",
    "test_windows_browser_runner.py",
)
VENV_TESTS = (
    ("venv_tests/test_ldap_tls_fixture.py", "actions/prepare-native-shard/action.yml"),
    ("venv_tests/test_management_tls.py", "actions/prepare-native-shard/action.yml"),
    ("venv_tests/test_sample_production_resources.py", "workflows/production-continuity.yml"),
)


def cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item


class ScriptInventory(unittest.TestCase):
    def test_exact_coverage(self):
        files = [p.relative_to(ROOT).as_posix() for p in ROOT.rglob("test_*.py")]
        self.assertCountEqual(files, [*STDLIB_TESTS, *(name for name, _ in VENV_TESTS)])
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

    def test_private_jobs(self):
        for name, workflow in VENV_TESTS:
            commands = (ROOT.parent / workflow).read_text().splitlines()
            self.assertTrue(any("unittest discover -s .github/scripts/venv_tests -p " in line
                                and Path(name).name in line for line in commands), name)
