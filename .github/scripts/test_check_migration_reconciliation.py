"""Negative controls for the cross-series migration gate."""
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


CHECK = runpy.run_path(str(Path(__file__).with_name("check-migration-reconciliation.py")))
OUTPUT = """Checked [ 0.1s] 229 checks: 228 pass, 1 fail, 0 warn, 31 skip
--- failure inherent_method_missing: method removed ---
Failed in:
  Client::folder, previously in file src/client.rs:12

Summary semver requires new major version: 1 major and 0 minor checks failed
Finished [ 0.2s] verysync-sidecar
"""
ROW = "| `Client::folder` | `folders::FoldersClient::get` | ABCD | Borrow |"


class MigrationTests(unittest.TestCase):
    def test_checked_paths(self):
        findings = CHECK["findings"](OUTPUT)
        table = CHECK["mapping"](ROW)
        targets = {"folders::FoldersClient::get"}
        CHECK["reconcile"](findings, table, targets)
        for replacement in ("", ROW.replace("::get", "::missing")):
            with self.subTest(row=replacement), self.assertRaises(ValueError):
                CHECK["reconcile"](findings, CHECK["mapping"](replacement), targets)

    def test_truncated_unknown_and_zero(self):
        for output in ("", OUTPUT.split("Finished")[0], OUTPUT.replace("229 checks", "0 checks"),
                       OUTPUT.replace("Client::folder", "unknown format"),
                       OUTPUT.replace("1 fail", "2 fail")):
            with self.subTest(output=output), self.assertRaises(ValueError):
                CHECK["findings"](output)

    def test_duplicate_mapping(self):
        with self.assertRaises(ValueError):
            CHECK["mapping"](ROW + "\n" + ROW)

    def test_members_expand_to_distinct_public_paths(self):
        table = CHECK["mapping"]("| `Peer` | `devices::Peer` | AB | Move `id` `status` |")
        self.assertEqual(table["Peer::id"], "devices::Peer::id")
        del table["Peer::status"]
        with self.assertRaises(ValueError):
            CHECK["reconcile"]({"Peer::status"}, table, set(table.values()))

    def test_history_requires_known_versions_and_sources(self):
        for tag in ("text", "text,0.1", "text,0.1.2"):
            with self.assertRaises(ValueError):
                CHECK["historical_blocks"](f"```{tag}\nold()\n```")
        with self.assertRaisesRegex(ValueError, "dev-baseline"):
            CHECK["compile_history"]("```text,0.1.2-dev\nold()\n```", None, None, None)

    def test_corrupt_before_reaches_compiler_and_failure_propagates(self):
        broken = "client.nonexistent_m4_method().await?"

        def reject(command, *, cwd, check):
            self.assertTrue(check)
            self.assertEqual(command[:5], ["cargo", "+1.99.1", "check", "--locked", "--offline"])
            self.assertIn(broken, (cwd / "before.rs").read_text())
            raise subprocess.CalledProcessError(101, command)

        with tempfile.TemporaryDirectory() as directory, patch("subprocess.run", side_effect=reject):
            source = Path(directory) / "source"
            source.mkdir()
            for version in ("0.1.1", "0.1.2-dev"):
                text = f"```text,{version}\n{broken};\n```"
                with self.subTest(version=version), self.assertRaises(subprocess.CalledProcessError):
                    CHECK["compile_history"](text, source, source, directory)
