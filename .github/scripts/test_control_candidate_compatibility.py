"""Exercise the offline comparison CLI with synthetic package identities."""
from hashlib import sha256
from importlib import import_module
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
LOCK = sha256(b"").hexdigest()


def package(path, version, commit, *, stamp=None, root=None, manifest_version=None, name="verysync-sidecar"):
    git = {"sha1": commit, **(stamp or {})}
    files = {
        ".cargo_vcs_info.json": json.dumps({"git": git}),
        "Cargo.toml": f'[package]\nname="{name}"\nversion="{manifest_version or version}"\n',
        "Cargo.lock": "",
    }
    root = root or f"verysync-sidecar-{version}"
    with tarfile.open(path, "w:gz") as archive:
        for name, text in files.items():
            member = tarfile.TarInfo(f"{root}/{name}")
            member.size = len(text.encode())
            archive.addfile(member, io.BytesIO(text.encode()))
    return sha256(path.read_bytes()).hexdigest()


class ComparisonPlan(unittest.TestCase):
    def test_registered_lines_and_pins(self):
        gate = import_module("check-control-candidate-compatibility")
        for version in ("0.2.0", "0.2.1", "0.2.10"):
            self.assertEqual(gate.comparison_plan(version), ("0.2.0", "patch", None, "B+C", "0.2"))
        self.assertEqual(gate.comparison_plan("0.3.0"), ("0.2.0", "minor", gate.MIGRATION_GUIDE, "C", "0.3"))
        with self.assertRaisesRegex(ValueError, "published 0.3.0 pin"):
            gate.comparison_plan("0.3.1")
        with patch.dict(gate.BASELINES, {"0.3.0": ("a" * 40, "b" * 64, LOCK)}):
            for version in ("0.3.1", "0.3.10"):
                self.assertEqual(gate.comparison_plan(version), ("0.3.0", "patch", None, "B+C", "0.3"))
                self.assertEqual(gate.comparison_baseline(version), "0.3.0")

    def test_invalid_or_unregistered_versions(self):
        gate = import_module("check-control-candidate-compatibility")
        for version in (None, 3, (), "0.3", "0.3.0-rc.1", "0.3.0+meta", "00.3.0", "0.03.0",
                        "0.3.01", "0.3.0\n", "0.4.0", "1.0.0"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                gate.comparison_plan(version)


class Comparison(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.evidence = self.root / "results"
        self.candidate = self.root / "candidate.crate"
        self.baseline = self.root / "baseline.crate"
        self.identity = self.root / "identity.json"
        self.checkout = self.root / "checkout"
        subprocess.run(["git", "init", "-q", self.checkout], check=True)
        self.data = {"locked_source_dependencies_sha256": LOCK}
        self.freeze("0.2.0")
        self.pins = {}
        self.checker = self.root / "checker"
        self.checker.write_text(f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
root = Path(__file__).parent
(root / "called").touch()
if sys.argv[1:] == ["--version"]:
    print("cargo-semver-checks 0.51.0")
else:
    assert os.environ["CARGO_NET_OFFLINE"] == "true"
    if (root / "empty").exists():
        sys.exit(0)
    print(json.dumps(sys.argv[1:]))
    if Path(__file__).with_name("fail").exists() and "--all-features" in sys.argv:
        print("     Checked [   0.145s] 229 checks: 228 pass, 1 fail, 0 warn, 31 skip")
        sys.exit(100)
    if (root / "zero").exists():
        print("     Checked [   0.145s] 0 checks: 0 pass, 260 skip")
    elif not (root / "echo").exists():
        print("     Checked [   0.145s] 229 checks: 229 pass, 31 skip")
""")
        self.checker.chmod(0o700)
        rustup = self.root / "rustup"
        rustup.write_text(f"""#!{sys.executable}
import sys
if sys.argv[1:] != ["run", "1.99.1", "rustc", "-vV"]:
    sys.exit(2)
print("rustc 1.99.1 (synthetic)")
""")
        rustup.chmod(0o700)

    def freeze(self, version, *, checkout_version=None, **options):
        manifest = self.checkout / "Cargo.toml"
        manifest.write_text(f'[package]\nname="verysync-sidecar"\nversion="{checkout_version or version}"\n')
        subprocess.run(["git", "add", "Cargo.toml"], cwd=self.checkout, check=True)
        subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                        "-c", "commit.gpgsign=false", "commit", "-qm", "fixture", "--allow-empty"],
                       cwd=self.checkout, check=True)
        self.data["source"], self.data["tree"] = subprocess.check_output(
            ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=self.checkout, text=True,
        ).splitlines()
        digest = package(self.candidate, version, self.data["source"], **options)
        self.data.update(version=version, candidate_crate_sha256=digest,
                         candidate_crate_bytes=self.candidate.stat().st_size)
        self.identity.write_text(json.dumps(self.data))

    def pin(self, version="0.2.0", **options):
        digest = package(self.baseline, version, "c" * 40, **options)
        self.pins[version] = ("c" * 40, digest, LOCK)
        return digest

    def invoke(self, *options):
        # Override only the synthetic archive pins in the child process.
        cli = f"""
from importlib import import_module
gate = import_module("check-control-candidate-compatibility")
gate.BASELINES.update({self.pins!r})
gate.main()
"""
        return subprocess.run([
            sys.executable, "-B", "-S", "-c", cli, "--candidate", self.candidate,
            "--identity", self.identity, "--checker", self.checker, "--cargo", self.root / "cargo",
            "--parent", self.root, "--evidence", self.evidence, *options,
        ], capture_output=True, text=True, cwd=self.checkout, timeout=20,
           env={"PATH": str(self.root) + os.pathsep + os.defpath, "PYTHONPATH": str(SCRIPTS)})

    def test_arguments(self):
        for options in ((), ("--self-check", "--baseline", self.baseline),
                        ("--self-check", "--release-type", "major")):
            with self.subTest(options=options):
                self.assertEqual(self.invoke(*options).returncode, 2)

    def test_self_identity(self):
        for key, reason in (("source", "identity"), ("tree", "identity"), ("candidate_crate_sha256", "checksum")):
            self.identity.write_text(json.dumps(self.data | {key: "wrong"}))
            result = self.invoke("--self-check")
            self.assertEqual(result.returncode, 1)
            self.assertIn(reason, result.stderr)
            self.assertFalse((self.root / "called").exists())

    def verify(self, result, mode, release_type, baseline_hash, commit, exits, baseline_version="0.2.0"):
        self.assertEqual(result.returncode, int(any(exits)), result.stderr)
        report = json.loads((self.evidence / "api-compatibility.json").read_text())
        self.assertEqual(report, json.loads(result.stdout))
        self.assertEqual(report["candidate_version"], self.data["version"])
        self.assertEqual(report["baseline_version"], baseline_version)
        self.assertEqual(report["mode"], mode)
        self.assertEqual(report["release_type"], release_type)
        self.assertEqual(report["baseline_crate_sha256"], baseline_hash)
        self.assertEqual(report["baseline_commit"], commit)
        self.assertEqual(report["candidate_commit"], self.data["source"])
        self.assertEqual(report["candidate_tree"], self.data["tree"])
        self.assertEqual(report["candidate_crate_sha256"], self.data["candidate_crate_sha256"])
        self.assertTrue(report["isolated_materials_removed"])
        flags = {"minimal": "--only-explicit-features", "default": "--default-features",
                 "all": "--all-features"}
        self.assertEqual([row["profile"] for row in report["profiles"]], list(flags))
        for row, code in zip(report["profiles"], exits):
            flag = flags[row["profile"]]
            log = (self.evidence / row["log"]).read_bytes()
            self.assertEqual(row["log_sha256"], sha256(log).hexdigest())
            self.assertEqual(row["flags"], [flag])
            self.assertEqual(row["exit"], code)
            self.assertEqual(row["checks"], dict(total=229, passed=228 if code else 229,
                                                 failed=int(bool(code)), warnings=0, skipped=31))
            args = json.loads(log.splitlines()[0])
            current = Path(args[1]).parent
            self.assertEqual(current.name, f"verysync-sidecar-{self.data['version']}")
            baseline = current if mode == "self-check" else current.parents[1] / f"baseline/verysync-sidecar-{baseline_version}"
            self.assertEqual(args, ["--manifest-path", str(current / "Cargo.toml"),
                                    "--baseline-root", str(baseline), "--release-type", release_type,
                                    "--color", "never", flag])

    def test_self_check(self):
        self.verify(self.invoke("--self-check"), "self-check", "patch",
                    self.data["candidate_crate_sha256"], self.data["source"], [0, 0, 0])

    def test_published_patch_comparisons(self):
        digest = self.pin()
        for version in ("0.2.0", "0.2.1", "0.2.10"):
            with self.subTest(version=version):
                self.freeze(version)
                self.evidence = self.root / version
                self.verify(self.invoke("--baseline", self.baseline, "--release-type", "patch"),
                            "baseline", "patch", digest, "c" * 40, [0, 0, 0])

    def reject_before_checker(self, *options):
        result = self.invoke(*options)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("ValueError", result.stderr)
        self.assertFalse((self.root / "called").exists())

    def test_patch_policy(self):
        self.pin()
        for version in ("0.2.1", "0.2.10"):
            self.freeze(version)
            for options in (("--self-check",), ("--baseline", self.baseline, "--release-type", "major"),
                            ("--baseline", self.baseline, "--release-type", "minor")):
                with self.subTest(version=version, options=options):
                    self.reject_before_checker(*options)
        self.pin("0.1.1")
        for version in ("0.2.0", "0.2.1"):
            self.freeze(version)
            self.reject_before_checker("--baseline", self.baseline, "--baseline-identity", "0.1.1")

    def test_transition_requires_external_pin_and_guide(self):
        self.freeze("0.3.0")
        self.pin()
        self.reject_before_checker("--self-check")
        self.reject_before_checker("--baseline", self.baseline)
        self.reject_before_checker("--baseline", self.baseline, "--baseline-identity", "0.1.1",
                                   "--release-type", "major")
        self.reject_before_checker("--baseline", self.baseline, "--release-type", "major")
        result = self.invoke("--baseline", self.baseline, "--release-type", "minor")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("migration-0.2-to-0.3.md", result.stderr)

    def test_future_patch_requires_new_published_pin(self):
        self.freeze("0.3.1")
        self.pin()
        self.reject_before_checker("--baseline", self.baseline)
        digest = self.pin("0.3.0")
        self.reject_before_checker("--self-check")
        self.reject_before_checker("--baseline", self.baseline, "--baseline-identity", "0.3.0",
                                   "--release-type", "minor")
        self.verify(self.invoke("--baseline", self.baseline, "--baseline-identity", "0.3.0"),
                    "baseline", "patch", digest, "c" * 40, [0, 0, 0], "0.3.0")

    def test_unsupported_versions(self):
        self.pin()
        for version in ("0.2.1-rc.1", "0.2.1+meta", "0.2.01", "0.2", "0.4.0", "0.2.x"):
            with self.subTest(version=version):
                self.freeze(version)
                self.reject_before_checker("--baseline", self.baseline)

    def test_checkout_version_cannot_be_downgraded(self):
        self.freeze("0.2.0", checkout_version="0.2.1")
        self.reject_before_checker("--self-check")

    def test_archive_identity(self):
        self.freeze("0.2.1")
        self.pin()
        self.baseline.write_bytes(b"changed")
        self.reject_before_checker("--baseline", self.baseline)
        for options in ({"stamp": {"sha1": "d" * 40}}, {"stamp": {"dirty": True}},
                        {"stamp": {"dirty": 0}}, {"manifest_version": "0.2.9"}, {"name": "other"}):
            with self.subTest(options=options):
                self.freeze("0.2.1")
                self.pin(**options)
                self.reject_before_checker("--baseline", self.baseline)
                self.pin()
                self.freeze("0.2.1", **options)
                self.reject_before_checker("--baseline", self.baseline)

    def test_missing_or_empty_checks(self):
        for mode in ("empty", "echo", "zero"):
            with self.subTest(mode=mode):
                marker = self.root / mode
                marker.touch()
                self.evidence = self.root / (mode + "-results")
                result = self.invoke("--self-check")
                self.assertEqual(result.returncode, 1)
                self.assertIn("ValueError", result.stderr)
                self.assertTrue((self.evidence / "minimal.log").is_file())
                marker.unlink()

    def test_major_profile_failure(self):
        digest = self.pin("0.1.1")
        (self.root / "fail").touch()
        result = self.invoke("--baseline", self.baseline, "--baseline-identity", "0.1.1", "--release-type", "major")
        self.verify(result, "baseline", "major", digest, "c" * 40, [0, 0, 100], "0.1.1")

    def test_patch_profile_failure(self):
        self.freeze("0.2.1")
        digest = self.pin()
        (self.root / "fail").touch()
        self.verify(self.invoke("--baseline", self.baseline), "baseline", "patch", digest, "c" * 40, [0, 0, 100])


if __name__ == "__main__":
    unittest.main()
