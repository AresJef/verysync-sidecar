"""Check pinned catalog coverage and exercise the compiled CLI in its build job."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class Catalog(unittest.TestCase):
    def test_upgrade_sources_have_matching_target_formats(self):
        releases = ROOT / "releases"
        current = json.loads((releases / "verysync-v2.33.2.json").read_bytes())
        older = json.loads((releases / "verysync-upgrade-test-source-v2.33.1.json").read_bytes())
        packages = {p["id"]: p for p in current["packages"] if p["in_scope"]}
        self.assertEqual(len(packages), 21)
        self.assertEqual(len({p["id"] for p in older["packages"]}), 6)
        for old in older["packages"]:
            self.assertTrue(old["alpha_target"])
            self.assertEqual(old["archive_format"], packages[old["id"]]["archive_format"])
            self.assertTrue(old["url"].endswith("/" + old["filename"]))


def check_cli(executable):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        archive = root / "invalid"
        archive.write_bytes(b"not a pinned archive")
        base = ["--parent", str(root), "--archive", str(archive), "--github-env", str(root / "env")]
        for argv in [["--help"], ["--invalid"], ["--package", "unknown"],
                     ["--package", "linux-amd64-standard"],
                     ["--package", "linux-amd64-standard", "--upgrade-source"]]:
            result = subprocess.run([executable, *base, *argv], capture_output=True, timeout=30)
            if argv == ["--help"]:
                if result.returncode or b"--archive" not in result.stdout:
                    raise AssertionError("missing CLI help")
            elif not result.returncode or result.stdout or b"panicked" in result.stderr:
                raise AssertionError("invalid input must fail without a receipt or panic")
            archive_failure = b"ARCHIVE_VERIFICATION_FAILED" in result.stderr.splitlines()
            if archive_failure != ("linux-amd64-standard" in argv):
                raise AssertionError(result.stderr)
            if list(root.iterdir()) != [archive]:
                raise AssertionError("failed preparation left output behind")


if __name__ == "__main__":
    check_cli(Path(sys.argv[1]).resolve(strict=True))
