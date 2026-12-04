"""Short positive and negative controls for the production resource observer."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "sample-production-resources.py"
SPEC = importlib.util.spec_from_file_location("sample_production_resources", SCRIPT)
SAMPLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SAMPLER)


class ResourceControls(unittest.TestCase):
    def test_window_bounds_identify_stability_growth_and_insufficient_data(self):
        baseline = [[99, 100, 101], [100], [101]]
        compare = lambda tail, cooldown: SAMPLER.assess_tail_windows(
            baseline, tail, cooldown, 1, 150
        )
        self.assertEqual(compare([[100], [99], [101]], [])["classification"], "within-baseline")
        self.assertEqual(compare([[115], [121], [130]], [])["classification"], "persistent-growth")
        self.assertEqual(compare([[115], [115], [115]], [])["classification"], "needs-cooldown")
        self.assertEqual(compare([[115], [115], [115]], [117])["classification"], "persistent-growth")
        self.assertEqual(compare([[115], [115], [115]], [101])["classification"], "recovered")
        self.assertEqual(compare([[101], [110]], [])["classification"], "insufficient-windows")
        self.assertEqual(compare([[150]], [])["classification"], "hard-limit")

    def test_gap_and_sleep_discontinuity_are_visible_independently(self):
        ns = 10**9
        previous = {"monotonic_ns": 30 * ns, "wall_ns": 120 * ns}
        self.assertEqual(SAMPLER.clock_discontinuities(
            previous, {"monotonic_ns": 60 * ns, "wall_ns": 150 * ns}, 90 * ns, 10 * ns
        ), [])
        self.assertEqual(SAMPLER.clock_discontinuities(
            previous, {"monotonic_ns": 123 * ns, "wall_ns": 213 * ns}, 90 * ns, 10 * ns
        ), ["heartbeat-gap"])
        self.assertEqual(SAMPLER.clock_discontinuities(
            previous, {"monotonic_ns": 60 * ns, "wall_ns": 250 * ns}, 90 * ns, 10 * ns
        ), ["wall-monotonic-discontinuity"])

    def test_independent_process_sampler_and_real_disk_floor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bucket = root / "staging"
            bucket.mkdir()
            (bucket / "known.bin").write_bytes(bytes(8192))
            process = SAMPLER.psutil.Process()
            command = [
                sys.executable, str(SCRIPT), "--root", str(root), "--bucket", "staging",
                "--process", f"sdk={os.getpid()}={process.create_time()}",
                "--interval", ".05", "--samples", "2",
            ]
            receipt = root / "samples.jsonl"
            subprocess.run(command + ["--output", str(receipt)], check=True, timeout=10)
            rows = [json.loads(line) for line in receipt.read_text().splitlines()]
            self.assertEqual([row["sequence"] for row in rows], [0, 1])
            self.assertEqual(rows[0]["disk"]["staging"]["logical_bytes"], 8192)
            self.assertGreaterEqual(rows[0]["disk"]["staging"]["allocated_bytes"], 8192)
            self.assertEqual(rows[0]["processes"]["sdk"]["pid"], os.getpid())
            self.assertNotEqual(rows[0]["processes"]["sampler"]["pid"], os.getpid())
            self.assertGreater(rows[0]["processes"]["sdk"]["rss_bytes"], 0)
            self.assertEqual(rows[1]["clock_findings"], [])
            guarded = root / "guarded.jsonl"
            result = subprocess.run(
                command + ["--output", str(guarded), "--reserve-bytes", str(2**63)],
                check=False, timeout=10,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(guarded.read_text())["stop_reason"], "volume-free-space-floor")

    def test_diagnostic_paths_reconcile_with_only_owned_bucket(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bucket = root / "coredata"
            nested = bucket / "primary"
            nested.mkdir(parents=True)
            (nested / "expected.log").write_bytes(bytes(8192))
            (bucket / "empty").touch()
            (root / "outside").write_bytes(b"outside the bucket")
            result = SAMPLER.disk_sample(bucket, include_details=True)
            self.assertEqual(set(result["file_bytes"]), {"primary/expected.log", "empty"})
            self.assertEqual(result["file_bytes"]["primary/expected.log"][0], 8192)
            self.assertEqual(result["logical_bytes"], sum(row[0] for row in result["file_bytes"].values()))
            self.assertEqual(result["allocated_bytes"], sum(row[1] for row in result["file_bytes"].values()))
            self.assertEqual(result["error_files"], {})

    @unittest.skipIf(os.name == "nt", "symlink creation can require Windows privileges")
    def test_disk_observer_preserves_and_does_not_follow_external_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "outside").mkdir()
            sentinel = root / "outside" / "sentinel"
            sentinel.write_bytes(b"leave this alone")
            (root / "staging").mkdir()
            (root / "staging" / "link").symlink_to(root / "outside", target_is_directory=True)
            result = SAMPLER.disk_sample(root / "staging")
            self.assertEqual(result["files"], 0)
            self.assertEqual(result["skipped_special"], 1)
            self.assertEqual(sentinel.read_bytes(), b"leave this alone")

    def test_disappearing_file_restarts_the_count_but_unreadable_data_stays_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            bucket = Path(directory)
            moving = bucket / "transient"
            steady = bucket / "stable"
            moving.write_bytes(b"transient")
            steady.write_bytes(b"stable contents")
            real_lstat = Path.lstat
            removed = []

            def disappearing(path):
                if path == moving and not removed:
                    moving.unlink()
                    removed.append(True)
                return real_lstat(path)

            with patch.object(Path, "lstat", disappearing):
                observed = SAMPLER.disk_sample(bucket)
            self.assertEqual(observed["files"], 1)
            self.assertEqual(observed["logical_bytes"], len(b"stable contents"))
            self.assertIsNotNone(observed["allocated_bytes"])
            self.assertEqual(observed["errors"], {})
            self.assertEqual(observed["discarded_scans"], [{"2": 1}])

            with patch.object(SAMPLER, "allocated_bytes", side_effect=PermissionError(13, "fixture")):
                observed = SAMPLER.disk_sample(bucket)
            self.assertIsNone(observed["allocated_bytes"])
            self.assertEqual(observed["errors"], {"13": 1})
            self.assertEqual(observed["discarded_scans"], [])

            with patch.object(SAMPLER, "allocated_bytes", side_effect=SAMPLER.DiskScanChanged):
                observed = SAMPLER.disk_sample(bucket)
            self.assertIsNone(observed["allocated_bytes"])
            self.assertEqual(observed["errors"], {"DiskScanChanged": 1})
            self.assertEqual(observed["discarded_scans"], [{"DiskScanChanged": 1}] * 2)


if __name__ == "__main__":
    unittest.main()
