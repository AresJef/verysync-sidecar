"""Negative controls for the isolated packaged consumer witnesses."""
import contextlib
import io
from pathlib import Path
import runpy
import unittest
from types import SimpleNamespace

CHECK = SimpleNamespace(**runpy.run_path(str(Path(__file__).with_name("check-consumer-storage-order.py"))))


class ConsumerOrder(unittest.TestCase):
    def test_reordered_duplicate_and_recovery_writes_fail(self):
        writes = [("PATCH", CHECK.DEVICE), ("DELETE", CHECK.DEVICE)]
        for observed, read, valid in [(writes, "GET", True), (writes[::-1], "GET", False),
                                      (writes * 2, "GET", False), (writes, "PATCH", False)]:
            fixture = CHECK.Fixture()
            fixture.requests = [("submit", method, path, "") for method, path in observed]
            fixture.requests.append(("readback", read, CHECK.CONFIG, ""))
            proof = CHECK.Evidence("wire")
            CHECK.assert_wire(proof, fixture, writes)
            self.assertEqual(not proof.failures, valid)

    def test_secrets_fail_and_public_log_is_redacted(self):
        with self.assertRaises(AssertionError):
            CHECK.verify_redaction(CHECK.API_KEY.encode())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertFalse(CHECK.Evidence("log").write(CHECK.Fixture(), value=CHECK.KEY))
        self.assertNotIn(CHECK.KEY, output.getvalue())

    def test_storage_probe_requires_unique_precommit_anchor(self):
        anchor = "            let temporary = stage_file(&self.directory, &bytes)?;\n"
        for source in ["", anchor * 2]:
            with self.assertRaises(ValueError):
                CHECK.instrument(source)
        probe, _ = CHECK.instrument(anchor + "commit();")
        self.assertLess(probe.index("test_storage_before_replace"), probe.index("commit();"))
