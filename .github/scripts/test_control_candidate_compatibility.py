"""Exercise the offline comparison CLI with synthetic package identities."""
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "check-control-candidate-compatibility.py"


def package(path, version, commit):
    files = {
        ".cargo_vcs_info.json": json.dumps({"git": {"sha1": commit}}),
        "Cargo.toml": f'[package]\nname="verysync-sidecar"\nversion="{version}"\n',
    }
    with tarfile.open(path, "w:gz") as archive:
        for name, text in files.items():
            member = tarfile.TarInfo(f"verysync-sidecar-{version}/{name}")
            member.size = len(text.encode())
            archive.addfile(member, io.BytesIO(text.encode()))
    return sha256(path.read_bytes()).hexdigest()


class Comparison(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.evidence = self.root / "results"
        self.candidate = self.root / "candidate.crate"
        self.baseline = self.root / "baseline.crate"
        self.identity = self.root / "identity.json"
        self.data = {
            "source": "a" * 40, "tree": "b" * 40, "version": "0.2.0",
            "candidate_crate_sha256": package(self.candidate, "0.2.0", "a" * 40),
        }
        self.identity.write_text(json.dumps(self.data))
        self.checker = self.root / "checker"
        self.checker.write_text(f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
if sys.argv[1:] == ["--version"]:
    print("cargo-semver-checks 0.51.0")
else:
    assert os.environ["CARGO_NET_OFFLINE"] == "true"
    print(json.dumps(sys.argv[1:]))
    if Path(__file__).with_name("fail").exists() and "--all-features" in sys.argv:
        sys.exit(100)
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
        self.script = SCRIPT

    def invoke(self, *options):
        return subprocess.run([
            sys.executable, "-B", self.script, "--candidate", self.candidate,
            "--identity", self.identity, "--checker", self.checker, "--cargo", self.root / "cargo",
            "--parent", self.root, "--evidence", self.evidence, *options,
        ], capture_output=True, text=True, env={"PATH": str(self.root) + os.pathsep + os.defpath})

    def test_arguments(self):
        for options in ((), ("--self-check", "--baseline", self.baseline),
                        ("--self-check", "--release-type", "major")):
            with self.subTest(options=options):
                self.assertEqual(self.invoke(*options).returncode, 2)

    def test_self_identity(self):
        for key, reason in (("source", "identity"), ("candidate_crate_sha256", "checksum")):
            self.identity.write_text(json.dumps(self.data | {key: "wrong"}))
            result = self.invoke("--self-check")
            self.assertEqual(result.returncode, 1)
            self.assertIn(reason, result.stderr)

    def verify(self, result, mode, release_type, baseline_hash, commit, exits):
        self.assertEqual(result.returncode, int(any(exits)), result.stderr)
        report = json.loads((self.evidence / "api-compatibility.json").read_text())
        self.assertEqual(report, json.loads(result.stdout))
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
            args = json.loads(log)
            current = Path(args[1]).parent
            self.assertEqual(current.name, "verysync-sidecar-0.2.0")
            baseline = current if mode == "self-check" else current.parents[1] / "baseline/verysync-sidecar-0.1.1"
            self.assertEqual(args, ["--manifest-path", str(current / "Cargo.toml"),
                                    "--baseline-root", str(baseline), "--release-type", release_type,
                                    "--color", "never", flag])

    def test_self_check(self):
        self.verify(self.invoke("--self-check"), "self-check", "patch",
                    self.data["candidate_crate_sha256"], self.data["source"], [0, 0, 0])

    def test_major_profile_failure(self):
        digest = package(self.baseline, "0.1.1", "c" * 40)
        # Pin the synthetic baseline only in a temporary copy of the CLI.
        self.script = self.root / SCRIPT.name
        source = SCRIPT.read_text()
        for name, value in (("BASELINE_SHA", digest), ("BASELINE_COMMIT", "c" * 40)):
            line = next(line for line in source.splitlines() if line.startswith(name + " = "))
            source = source.replace(line, f"{name} = {value!r}")
        self.script.write_text(source)
        (self.root / "fail").touch()
        result = self.invoke("--baseline", self.baseline, "--release-type", "major")
        self.verify(result, "baseline", "major", digest, "c" * 40, [0, 0, 100])


if __name__ == "__main__":
    unittest.main()
