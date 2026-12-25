"""Negative controls for the cross-series migration gate."""
from importlib import import_module
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


from test_control_candidate_compatibility import LOCK, package

migration = import_module("check-migration-reconciliation")
CHECK = vars(migration)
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


class MigrationCandidate(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.candidate = self.root / "candidate.crate"
        self.identity = self.root / "package.json"
        self.source = "a" * 40
        self.tree = "b" * 40
        baseline = self.root / "baseline.crate"
        digest = package(baseline, "0.1.1", "c" * 40)
        self.enterContext(patch.dict(migration.compatibility.BASELINES, {"0.1.1": ("c" * 40, digest, LOCK)}))
        self.enterContext(patch.object(Path, "cwd", return_value=self.root))
        self.enterContext(patch.object(migration.compatibility, "checkout", return_value=(self.source, self.tree)))
        guide = self.root / "guide.md"
        guide.write_text(ROW + "\n```text,0.1.1\nold();\n```\n")
        self.argv = ["migration", "--baseline", str(baseline), "--candidate", str(self.candidate),
                     "--guide", str(guide), "--checker", str(self.root / "checker"),
                     "--evidence", str(self.root / "logs")]
        self.enterContext(patch("subprocess.check_output", return_value="cargo-semver-checks 0.51.0"))
        self.commands = self.enterContext(patch("subprocess.run", side_effect=self.execute))
        self.enterContext(patch.object(migration, "rustdoc", side_effect=self.paths))

    def paths(self, root):
        if root.name == "verysync-sidecar-0.1.1":
            return {"Client::folder"}
        return {"folders::FoldersClient::get"}

    def execute(self, command, **kwargs):
        if command[0] == "cargo":
            self.assertIn("old();", (kwargs["cwd"] / "before.rs").read_text())
            return subprocess.CompletedProcess(command, 0)
        self.assertEqual(command[2].parent.name, f"verysync-sidecar-{self.version}")
        self.assertEqual(command[4].name, "verysync-sidecar-0.1.1")
        banner = f"Checking verysync-sidecar v0.1.1 -> v{self.banner} (assume patch change)\n"
        return subprocess.CompletedProcess(command, 100, banner + OUTPUT)

    def freeze(self, version, **options):
        self.version = self.banner = version
        (self.root / "Cargo.toml").write_text(f'[package]\nname="verysync-sidecar"\nversion="{version}"\n')
        digest = package(self.candidate, version, self.source, **options)
        self.identity.write_text(json.dumps(dict(
            version=version, source=self.source, tree=self.tree, candidate_crate_sha256=digest,
            candidate_crate_bytes=self.candidate.stat().st_size, locked_source_dependencies_sha256=LOCK,
        )))

    def invoke(self):
        with patch("sys.argv", self.argv + ["--identity", str(self.identity)]):
            migration.main()

    def test_reconcile_frozen_versions(self):
        for version in ("0.2.0", "0.2.1"):
            with self.subTest(version=version):
                self.freeze(version)
                self.commands.reset_mock()
                self.invoke()
                commands = [call.args[0] for call in self.commands.call_args_list]
                self.assertEqual(commands[0][0], "cargo")
                self.assertEqual([cmd[-1] for cmd in commands[1:]],
                                 ["--only-explicit-features", "--default-features", "--all-features"])

    def test_identity_required(self):
        with patch("sys.argv", self.argv), self.assertRaises(SystemExit) as error:
            migration.main()
        self.assertEqual(error.exception.code, 2)
        self.commands.assert_not_called()

    def test_bad_checksum_or_version_prevents_compilation(self):
        self.freeze("0.2.1")
        self.candidate.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.invoke()
        self.freeze("0.2.1-rc.1")
        with self.assertRaises(ValueError):
            self.invoke()
        self.commands.assert_not_called()

    def test_reject_unverified_archive_before_comparison(self):
        for options in ({"stamp": {"sha1": "d" * 40}}, {"stamp": {"dirty": True}},
                        {"root": "verysync-sidecar-0.2.0"}, {"manifest_version": "0.2.0"}, {"name": "other"}):
            with self.subTest(options=options):
                self.freeze("0.2.1", **options)
                self.commands.reset_mock()
                with self.assertRaises(ValueError):
                    self.invoke()
                self.assertTrue(all(call.args[0][0] == "cargo" for call in self.commands.call_args_list))

    def test_stale_banner(self):
        self.freeze("0.2.1")
        self.banner = "0.2.0"
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.commands.call_args.args[0][-1], "--only-explicit-features")
