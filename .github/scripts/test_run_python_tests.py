"""Drive the discovery entry point against isolated synthetic suites."""
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

RUNNER = Path(__file__).with_name("run-python-tests.py")


class PythonEvidence(unittest.TestCase):
    def invoke(self, body, *args, module="test_fixture", valid=False):
        with tempfile.TemporaryDirectory() as directory:
            source = "import unittest\nimport sys\n" + textwrap.dedent(body)
            (Path(directory) / (module + ".py")).write_text(source, encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", "-S", RUNNER, "--start-dir", directory,
                                     "--pattern", "test_*.py", *args], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode == 0, valid, result.stderr)
        return result.stdout

    def test_discovery_rejects_links_before_importing_any_module(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            suite = root / "suite"
            suite.mkdir()
            marker = root / "imported"
            source = f"from pathlib import Path\nPath({str(marker)!r}).touch()\n"
            (suite / "test_first.py").write_text(source, encoding="utf-8")
            outside = root / "outside"
            outside.mkdir()
            target = outside / "test_target.py"
            target.write_text(source, encoding="utf-8")
            for link, destination, start in ((suite / "test_linked.py", target, suite),
                                             (suite / "nested" / "linked", outside, suite),
                                             (root / "linked_suite", outside, root / "linked_suite")):
                link.parent.mkdir(exist_ok=True)
                link.symlink_to(destination, target_is_directory=destination.is_dir())
                result = subprocess.run([sys.executable, "-I", "-B", "-S", RUNNER, "--start-dir", start,
                                         "--pattern", "test_*.py"], capture_output=True, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{link.name}:1 [link]", result.stderr)
                self.assertFalse(marker.exists())
                link.unlink()

    def test_empty_all_skipped_and_all_expected_failure(self):
        for body in ("pass", """
            class Suite(unittest.TestCase):
                @unittest.skip("not registered")
                def test_skip(self): pass
        """, """
            class Suite(unittest.TestCase):
                @unittest.expectedFailure
                def test_expected(self): self.fail()
        """):
            self.assertIn("actual_passed=0", self.invoke(body, "--allow-platform-skips"))

    def test_unregistered_subtest_and_class_skips_cannot_hide_behind_a_pass(self):
        body = """
            class Suite(unittest.TestCase):
                def test_pass(self): pass
                def test_partial(self):
                    with self.subTest(case=1):
                        self.skipTest("unknown")
            class Other(unittest.TestCase):
                @classmethod
                def setUpClass(cls): raise unittest.SkipTest("class")
                def test_never(self): pass
        """
        self.assertIn("actual_passed=1 skipped=2", self.invoke(body, "--allow-platform-skips"))

    def test_platform_skip_requires_matching_identity_platform_and_opt_in(self):
        name, reason = (
            ("test_windows_counts_same_handle_sizes_after_a_write_between_stat_and_open",
             "checks the native Windows file information query") if sys.platform != "win32" else
            ("test_real_reusable_pages_distinguish_residency_from_footprint", "requires Darwin reusable pages")
        )
        body = f"""
            class ResourceControls(unittest.TestCase):
                @unittest.skip("{reason}")
                def {name}(self): pass
                def test_pass(self): pass
        """
        module = "test_sample_production_resources"
        self.invoke(body, module=module)
        self.invoke(body, "--allow-platform-skips")
        self.invoke(body.replace("def test_pass(self): pass", ""), "--allow-platform-skips", module=module)
        result = self.invoke(body, "--allow-platform-skips", "--interpreter", sys.executable,
                             module=module, valid=True)
        self.assertIn("actual_passed=1 skipped=1", result)
