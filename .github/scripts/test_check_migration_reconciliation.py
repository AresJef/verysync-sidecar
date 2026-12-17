"""Negative controls for the cross-series migration gate."""
from pathlib import Path
import runpy
import unittest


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
