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
VERIFY_SPEC = importlib.util.spec_from_file_location("check_continuity", SCRIPT.with_name("check-production-continuity.py"))
VERIFIER = importlib.util.module_from_spec(VERIFY_SPEC)
VERIFY_SPEC.loader.exec_module(VERIFIER)
ATTRIBUTION_SPEC = importlib.util.spec_from_file_location(
    "production_attribution", SCRIPT.with_name("probe-production-attribution.py"))
ATTRIBUTION = importlib.util.module_from_spec(ATTRIBUTION_SPEC)
ATTRIBUTION_SPEC.loader.exec_module(ATTRIBUTION)


class ResourceControls(unittest.TestCase):
    def test_rss_comparison_uses_each_owned_process_warm_reference(self):
        def windows(warm, observed):
            return [[{"processes": {"sdk": {"rss_bytes": value}}, "disk": {},
                      "warm_rss_bytes": {"sdk": warm}}] for value in observed]

        def observed(warm, values):
            return [VERIFIER.metrics(window, comparable=True)["sdk.rss_bytes"] for window in windows(warm, values)]

        reference = observed(1_000_000, (1_000_000, 1_001_000, 999_000))
        stable = observed(2_000_000, (2_000_000, 2_001_000, 2_000_000))
        growing = observed(2_000_000, (2_020_000, 2_040_000, 2_060_000))
        limit = 2**63
        self.assertEqual(SAMPLER.assess_tail_windows(reference, stable, [0], 4096, limit)["classification"],
                         "within-baseline")
        self.assertEqual(SAMPLER.assess_tail_windows(reference, growing, [60000], 4096, limit)["classification"],
                         "persistent-growth")

    def test_owned_storage_is_reconciled_without_absorbing_unknown_growth(self):
        facts = {"round": 49, "unix_ns": 10, "result": {"verified_bytes": 8192, "verified_files": 1,
                 "manifest_bytes": 100, "copy_owner_bytes": 34}}
        core = {"file_bytes": {VERIFIER.CORE_LOGS[0]: [1000, 4096],
                               VERIFIER.CORE_LOGS[1]: [2000, 4096],
                               VERIFIER.SECONDARY_GENERATION: [320, 4096],
                               VERIFIER.HISTORY_WAL: [4152, 8192]},
                "logical_bytes": 10000, "allocated_bytes": 24576}
        backups = {"file_bytes": {"round-49/manifest.json": [100, 4096],
                                  "round-49/.verysync-sidecar-copy-owner": [34, 4096]},
                   "logical_bytes": 8326, "allocated_bytes": 16384, "files": 3}
        point = {"wall_ns": 20, "disk": {"coredata": core, "backups": backups}}
        stable = VERIFIER.account_storage(point, [facts], 0, 4120, 1)
        self.assertEqual(stable["backups.logical_bytes"], 8192)
        self.assertEqual(stable["coredata.logical_bytes"], 2528)
        core["logical_bytes"] += 1234
        self.assertEqual(VERIFIER.account_storage(point, [facts], 0, 4120, 1)["coredata.logical_bytes"], 3762)
        with self.assertRaisesRegex(ValueError, "one frame per independently verified write"):
            VERIFIER.account_storage(point, [facts], 0, 4120, 0)
        with self.assertRaisesRegex(ValueError, "actual verified replacements"):
            VERIFIER.account_storage(point, [], 0, 4120, 1)
        core["file_bytes"][VERIFIER.CORE_LOGS[0]][0] = 65_537
        with self.assertRaisesRegex(ValueError, "above its maintenance threshold"):
            VERIFIER.account_storage(point, [facts], 0, 4120, 1)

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

    def test_accounted_paths_stay_in_their_owned_bucket(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bucket = root / "coredata"
            nested = bucket / "c"
            nested.mkdir(parents=True)
            (nested / ".verysync-sidecar-core.log").write_bytes(bytes(8192))
            (nested / "unclassified.log").write_bytes(bytes(16384))
            (root / "outside").write_bytes(b"outside the bucket")
            result = SAMPLER.disk_sample(bucket, track_parts=True)
            self.assertEqual(set(result["file_bytes"]), {"c/.verysync-sidecar-core.log"})
            self.assertEqual(result["file_bytes"]["c/.verysync-sidecar-core.log"][0], 8192)
            self.assertEqual(result["files"], 2)
            self.assertEqual(result["logical_bytes"], 24576)
            self.assertGreater(result["allocated_bytes"], result["file_bytes"]["c/.verysync-sidecar-core.log"][1])
            self.assertEqual(result["error_files"], {})

    def test_diagnostic_inventory_keeps_unclassified_owned_files_separate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bucket = root / "coredata"
            nested = bucket / "c"
            nested.mkdir(parents=True)
            (nested / ".verysync-sidecar-core.log").write_bytes(bytes(8192))
            (nested / "unclassified.bin").write_bytes(bytes(16384))
            (root / "unrelated.bin").write_bytes(bytes(4096))

            ordinary = SAMPLER.disk_sample(bucket, track_parts=True)
            diagnostic = SAMPLER.disk_sample(bucket, track_parts=True, inventory=True)

            self.assertNotIn("inventory", ordinary)
            self.assertEqual(diagnostic["file_bytes"], ordinary["file_bytes"])
            self.assertEqual(diagnostic["logical_bytes"], ordinary["logical_bytes"])
            self.assertEqual(diagnostic["allocated_bytes"], ordinary["allocated_bytes"])
            self.assertEqual(diagnostic["inventory"]["c/unclassified.bin"][0], 16384)
            self.assertEqual(set(diagnostic["inventory"]),
                             {"c/.verysync-sidecar-core.log", "c/unclassified.bin"})

    def test_diagnostic_wal_header_rejects_wrong_length_and_non_sqlite_data(self):
        with tempfile.TemporaryDirectory() as directory:
            wal = Path(directory) / "fixture.wal"
            header = b"".join(value.to_bytes(4, "big") for value in (0x377F0682, 3007000, 4096))
            wal.write_bytes(header + bytes(20 + 4120))
            seen = ATTRIBUTION.sqlite_header(wal, wal.stat().st_size)
            self.assertEqual(seen, {"state": "measured", "page_bytes": 4096,
                                    "frame_bytes": 4120, "frames": 1, "size": 4152})
            self.assertEqual(ATTRIBUTION.sqlite_header(wal, 32), {"state": "changed"})
            wal.write_bytes(bytes(4152))
            self.assertEqual(ATTRIBUTION.sqlite_header(wal, 4152), {"state": "unrecognized"})

    def test_diagnostic_rss_is_bound_to_the_expected_creation_time(self):
        process = SAMPLER.psutil.Process()
        identity = {"pid": process.pid, "creation_time": process.create_time()}
        observed = ATTRIBUTION.private_memory(identity)
        self.assertEqual(observed["state"], "measured")
        self.assertGreater(observed["bytes"]["rss"], 0)
        with patch.object(SAMPLER.psutil.Process, "memory_full_info", side_effect=SAMPLER.psutil.AccessDenied):
            basic = ATTRIBUTION.private_memory(identity)
        self.assertEqual(basic["detail"], {"state": "unavailable", "reason": "AccessDenied"})
        self.assertGreater(basic["bytes"]["rss"], 0)
        self.assertNotIn("uss", basic["bytes"])
        identity["creation_time"] -= 1
        self.assertEqual(ATTRIBUTION.private_memory(identity), {"state": "different-process"})

    def test_disk_allocation_counts_a_hard_link_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "original"
            original.write_bytes(bytes(8192))
            one = SAMPLER.disk_sample(root)
            os.link(original, root / "alias")
            both = SAMPLER.disk_sample(root)
            self.assertEqual(both["files"], 2)
            self.assertEqual(both["logical_bytes"], 2 * one["logical_bytes"])
            self.assertIsNotNone(one["allocated_bytes"])
            self.assertEqual(both["allocated_bytes"], one["allocated_bytes"])

    @unittest.skipUnless(os.name == "nt", "checks the native Windows file information query")
    def test_windows_counts_same_handle_sizes_after_a_write_between_stat_and_open(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            file = root / "growing.log"
            file.write_bytes(bytes(8192))
            initial = file.lstat()
            real = SAMPLER.file_measurement

            def grow_then_read(path, metadata):
                self.assertEqual(metadata.st_size, initial.st_size)
                with path.open("ab") as output:
                    output.write(bytes(8192))
                return real(path, metadata)

            with patch.object(SAMPLER, "file_measurement", side_effect=grow_then_read):
                result = SAMPLER.disk_sample(root)
            self.assertEqual(result["discarded_scans"], [])
            self.assertEqual(result["errors"], {})
            self.assertEqual(result["logical_bytes"], 16384)
            self.assertGreaterEqual(result["allocated_bytes"], 16384)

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

            with patch.object(SAMPLER, "file_measurement", side_effect=PermissionError(13, "fixture")):
                observed = SAMPLER.disk_sample(bucket)
            self.assertIsNone(observed["allocated_bytes"])
            self.assertEqual(observed["errors"], {"13": 1})
            self.assertEqual(observed["discarded_scans"], [])

            with patch.object(SAMPLER, "file_measurement", side_effect=SAMPLER.DiskScanChanged):
                observed = SAMPLER.disk_sample(bucket)
            self.assertIsNone(observed["allocated_bytes"])
            self.assertEqual(observed["errors"], {"DiskScanChanged": 1})
            self.assertEqual(observed["discarded_scans"], [{"DiskScanChanged": 1}] * 2)


if __name__ == "__main__":
    unittest.main()
