"""Verify independent consumer inputs without building or running the engine."""
from pathlib import Path
import re
import runpy
import subprocess
import tarfile
import tempfile
import tomllib
import unittest

import consumer_harness as harness

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
UPGRADE = runpy.run_path(str(SCRIPTS / "prepare-upgrade-receipt-consumer.py"))
PRODUCTION = runpy.run_path(str(SCRIPTS / "prepare-production-run.py"))


class ConsumerHarness(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.root = self.work / "repo"
        self.root.mkdir()

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, *args], check=True, capture_output=True)

    def repository(self):
        self.git("init")
        tests = self.root / "tests"
        tests.mkdir()
        (tests / "target.rs").write_bytes(b"test")
        self.git("add", "tests")
        self.git("-c", "user.email=test@example.invalid", "-c", "user.name=Fixture",
                 "commit", "--no-gpg-sign", "-m", "fixture")
        return harness.checkout(self.root)

    def test_checkout_identity_and_cleanliness(self):
        head, tree = self.repository()
        self.assertEqual(harness.checkout(self.root, head, tree), (head, tree))
        for commit, expected_tree in [("0" * 40, tree), (head, "0" * 40)]:
            with self.assertRaises(ValueError):
                harness.checkout(self.root, commit, expected_tree)
        for name in ("extra.rs", "target.rs"):
            path = self.root / "tests" / name
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                harness.checkout(self.root, head, tree)
            path.unlink()

    def test_only_regular_tracked_test_blobs(self):
        head, _ = self.repository()
        destination = self.work / "consumer"
        for name in ("../escape", "/absolute", "C:/escape", "a\\b", "a//b", "./a", "missing.rs"):
            with self.assertRaises(ValueError):
                harness.copy_tests(self.root, head, destination, [name])
        # Record a Git symlink even on Windows hosts without symlink privileges.
        link = subprocess.check_output(["git", "-C", self.root, "hash-object", "-w", "--stdin"],
                                       input=b"../../outside").decode().strip()
        self.git("update-index", "--add", "--cacheinfo", f"120000,{link},tests/link")
        tree = subprocess.check_output(["git", "-C", self.root, "write-tree"], text=True).strip()
        with self.assertRaises(ValueError):
            harness.copy_tests(self.root, tree, destination, ["link"])

    def test_archive_rejects_unsafe_members_and_wrong_identity(self):
        prefix = "verysync-sidecar-1/"
        for name, kind in [("../escape", tarfile.REGTYPE), ("/absolute", tarfile.REGTYPE),
                           (prefix + "../escape", tarfile.REGTYPE), (prefix + "link", tarfile.SYMTYPE),
                           (prefix + "link", tarfile.LNKTYPE), (prefix + "FILE", tarfile.REGTYPE)]:
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as directory:
                archive = Path(directory) / "candidate.crate"
                with tarfile.open(archive, "w:gz") as stream:
                    stream.addfile(tarfile.TarInfo(prefix + "file"))
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    member.linkname = "../outside"
                    stream.addfile(member)
                identity = dict(version="1", candidate_crate_bytes=archive.stat().st_size,
                                candidate_crate_sha256=harness.sha256(archive))
                with self.assertRaisesRegex(ValueError, "unsafe"):
                    harness.unpack(archive, Path(directory) / "out", identity)
                for field, value in (("candidate_crate_bytes", 0), ("candidate_crate_sha256", "")):
                    with self.assertRaisesRegex(ValueError, "size or SHA"):
                        harness.unpack(archive, self.work / "out", {**identity, field: value})

    def test_direct_versions_and_windows_scope(self):
        harness.write_manifest(ROOT, self.work, self.work / "package", "fixture",
                               ("serde", "sha2", "tokio"), features={"engine-tests": []})
        text = (self.work / "Cargo.toml").read_text()
        manifest = tomllib.loads(text)
        self.assertEqual(text.count("windows-sys ="), 1)
        lock = tomllib.loads((ROOT / "Cargo.lock").read_text())
        sdk = next(row for row in lock["package"] if row["name"] == "verysync-sidecar")
        for name, spec in manifest["dev-dependencies"].items():
            version = spec["version"].removeprefix("=")
            self.assertTrue(any(row["name"] == name and row["version"] == version for row in lock["package"]))
        windows = manifest["target"]["cfg(windows)"]["dev-dependencies"]["windows-sys"]
        self.assertIn("windows-sys " + windows["version"][1:], sdk["dependencies"])
        unix = manifest["target"]["cfg(unix)"]["dev-dependencies"]
        libc, = [row["version"] for row in lock["package"] if row["name"] == "libc"]
        self.assertEqual(unix["libc"]["version"], "=" + libc)

    def test_exact_transitive_sources_and_receipt_hashes(self):
        tests = ROOT / "tests"
        for targets, names in [
            (["upgrade_engine.rs", "upgrade_receipt_contract.rs"], UPGRADE["UPGRADE_TESTS"]),
            (["file_transfer_engine.rs"], PRODUCTION["TRANSFER_TESTS"]),
        ]:
            required = set()
            while targets:
                name = targets.pop()
                if name in required:
                    continue
                required.add(name)
                source = tests / name
                for path in re.findall(r'(?:#\[path = |include!\()"([^"]+)"', source.read_text(encoding="utf-8")):
                    targets.append((source.parent / path).resolve().relative_to(tests).as_posix())
            self.assertCountEqual(names, required)
        head = subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
        hashes = harness.copy_tests(ROOT, head, self.work / "tests", UPGRADE["UPGRADE_TESTS"])
        self.assertEqual(list(hashes), sorted(UPGRADE["UPGRADE_TESTS"]))
        for path in (tests / "upgrade_engine/receipt_native").glob("*.rs"):
            name = path.relative_to(tests).as_posix()
            self.assertEqual(hashes[name], harness.sha256(path))
            digest = UPGRADE["native_digest"]
            self.assertNotEqual(digest(hashes), digest({**hashes, name: "modified"}))
