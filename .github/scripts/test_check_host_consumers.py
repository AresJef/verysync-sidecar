"""Offline contract checks for the synthetic host driver."""
import importlib
import json
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch

driver = importlib.import_module("check-host-consumers")


class HostConsumers(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def test_external_baseline_only(self):
        inside = driver.REPOSITORY / "Cargo.toml"
        alias = self.root / "alias.crate"
        alias.symlink_to(inside)
        for path in (inside, alias, self.root / "missing"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                driver.select_packages(None, path)
        archive = self.root / "baseline.crate"
        archive.write_bytes(b"incorrect checksum")
        self.assertEqual(driver.select_packages(None, archive), ["B"])
        with self.assertRaises(ValueError):
            driver.compat.unpack_baseline(archive, self.root / "unpacked", "0.2.0")

    def test_matrix_version_policy(self):
        archive = self.root / "baseline.crate"
        archive.touch()
        self.assertEqual(driver.select_packages("0.2.0", archive), ["B", "C"])
        self.assertEqual(driver.select_packages("0.2.1", None), ["C"])
        self.assertEqual(driver.select_packages("0.2.0", None, True), ["C"])
        for version, baseline in ((None, None), ("0.2.0", None), ("0.2.1", archive)):
            with self.subTest(version=version), self.assertRaises(ValueError):
                driver.select_packages(version, baseline)

    def test_consumer_uses_only_its_own_lock_and_minimal_features(self):
        examples = self.root / "examples"
        (examples / "common").mkdir(parents=True)
        for item in ("diagnose_instance.rs", "desktop_events.rs", "owned_service.rs",
                     "common/host_connection.rs", "preview_control.rs"):
            (examples / item).touch()
        for index in (1, 2):
            source = self.root / f"archive-{index}"
            source.mkdir()
            (source / "Cargo.toml").write_text('[package]\nversion="0.2.0"\n', encoding="utf8")
            locked = f"1.54.{index}"
            dependencies = ["serde", "serde_json", "tokio"]
            original = ('[[package]]\nname="verysync-sidecar"\nversion="0.2.0"\n'
                        f'dependencies={json.dumps(dependencies)}\n')
            for name in dependencies:
                original += f'[[package]]\nname="{name}"\nversion="{locked}"\n'
            (source / "Cargo.lock").write_text(original, encoding="utf8")
            project = self.root / f"consumer-{index}"

            def cargo(command, *, cwd, env, **kwargs):
                self.assertEqual(cwd, project)
                self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
                self.assertEqual(Path(env["CARGO_TARGET_DIR"]), project / "target")
                lock = cwd / "Cargo.lock"
                if command[1] == "metadata":
                    self.assertEqual(lock.read_text(encoding="utf8"), original)
                    with lock.open("a", encoding="utf8") as stream:
                        stream.write('[[package]]\nname="host_consumer"\nversion="0.0.0"\n')
                else:
                    self.assertIn("--frozen", command)
                return driver.subprocess.CompletedProcess(command, 0)

            with patch.object(driver, "REPOSITORY", self.root), patch.object(
                    driver.subprocess, "run", side_effect=cargo):
                driver.build(project, source)
            manifest = tomllib.loads((project / "Cargo.toml").read_text(encoding="utf8"))
            deps = manifest["dependencies"]
            self.assertEqual(set(deps), {"verysync-sidecar", *dependencies})
            self.assertEqual(deps["verysync-sidecar"]["path"], source.as_posix())
            self.assertEqual(deps["serde_json"], "=" + locked)
            self.assertEqual(deps["serde"]["features"], ["derive"])
            self.assertEqual(deps["tokio"]["version"], "=" + locked)
            self.assertEqual(set(deps["tokio"]["features"]), {"macros", "rt-multi-thread", "time", "sync"})
            self.assertEqual((source / "Cargo.lock").read_text(encoding="utf8"), original)

    def test_preview_fence_preserves_document_fields(self):
        line = '{"folder": {"id":"<folder-id>","paused":true},"folders":[]}'
        block = f"\x60\x60\x60json\n{line}\n\x60\x60\x60\n"
        heading = "### Private preview input\n"
        replacements = {"folder-id": "synthetic"}
        valid, invalid = driver.preview_inputs(block + heading + block + "## Later\n" + block,
                                               replacements)
        self.assertEqual(valid, line.replace("<folder-id>", "synthetic"))
        self.assertEqual(invalid, valid.replace('"folder"', '"folders().get"'))
        for document in (block, heading, heading + block * 2, (heading + block) * 2,
                         heading + block.replace("<folder-id>", "<unapproved>")):
            with self.subTest(document=document), self.assertRaises(ValueError):
                driver.preview_inputs(document, replacements)

    def test_redaction_guard_rejects_each_deliberate_leak(self):
        markers = ["synthetic-key", "synthetic-path", driver.device()]
        driver.check_private(b"sanitized", markers)
        driver.self_check(markers)
        for marker in markers:
            with self.assertRaises(ValueError):
                driver.check_private(json.dumps({"unexpected": marker}).encode(), markers)
        with patch.object(driver, "check_private", return_value=None), self.assertRaises(ValueError):
            driver.self_check(markers)

    def test_missing_duplicate_skipped_or_empty_matrix_fails(self):
        rows = [dict(id=case, result="passed") for case in sorted(driver.EXPECTED)]
        self.assertEqual(len(rows), 33)
        driver.verify_cases(rows)
        for invalid in ([], rows[1:], rows + rows[:1], rows[1:] + rows[1:2],
                        [dict(rows[0], result="skipped"), *rows[1:]]):
            with self.subTest(size=len(invalid)), self.assertRaises(ValueError):
                driver.verify_cases(invalid)

    def test_ephemeral_loopback_excludes_reserved_ports(self):
        for port in (0, 18886, 21027):
            self.assertFalse(driver.allowed_port(port))
        address, port = driver.authority().split(":")
        self.assertEqual(address, "127.0.0.1")
        self.assertTrue(driver.allowed_port(int(port)))
