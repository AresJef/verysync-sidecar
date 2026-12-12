"""Short positive and negative controls for the production resource observer."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "sample-production-resources.py"
SPEC = importlib.util.spec_from_file_location("sample_production_resources", SCRIPT)
SAMPLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SAMPLER)
VERIFY_SPEC = importlib.util.spec_from_file_location("check_continuity", SCRIPT.with_name("check-production-continuity.py"))
VERIFIER = importlib.util.module_from_spec(VERIFY_SPEC)
VERIFY_SPEC.loader.exec_module(VERIFIER)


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

    def rss_result(self, rounds, cooldown, pre_drop=None, baseline=-2):
        # Units are MiB. Calibration is centered at 64 MiB and this process warmed up at 54 MiB.
        mib = 1024**2
        warm = 54 * mib
        values = [value * mib for value in rounds]
        cold = cooldown * mib

        def assess(center, offset):
            return SAMPLER.assess_tail_windows([[center * mib]] * 3,
                                               [[value - offset] for value in values[-3:]],
                                               [cold - offset], 4096, 2**63)

        original = assess(baseline, warm)
        raw = assess(64, 0)
        result = VERIFIER.guard_rss(original, raw, values, cold, warm, pre_drop)
        if "rss_guard" in result:
            self.assertEqual(result["original_classification"], original["classification"])
            for key in ("baseline", "tolerance", "final_medians"):
                self.assertEqual(result[key], original[key])
        return result

    def test_negative_baseline_requires_bounded_growth_and_a_flat_tail(self):
        for value in (53, 54):
            result = self.rss_result([value] * 8, value)
            self.assertEqual(result["classification"], "within-baseline")
            self.assertEqual(result["original_classification"], "persistent-growth")
        for rounds, cold in (([54] * 5 + [53, 53.5, 54], 54), ([54] * 8, 65)):
            result = self.rss_result(rounds, cold, pre_drop=70 * 1024**2)
            self.assertEqual(result["classification"], "persistent-growth")

    def test_only_one_synchronized_warmup_drop_can_explain_a_rebound(self):
        def point(index, value):
            return {"wall_ns": index, "processes": {
                role: {"rss_bytes": value * 1024**2} for role in VERIFIER.ROLES}}

        points = [point(i, value) for i, value in enumerate([60, 61, 60, 54, 54, 54, 48])]
        reference = VERIFIER.pre_drop_reference(points, -1, 6)
        self.assertEqual(reference["sdk"], 60 * 1024**2)
        result = self.rss_result([60] * 8, 60, reference["sdk"])
        self.assertEqual(result["classification"], "within-baseline")
        self.assertEqual(result["rss_guard"], "synchronized-warmup-drop")
        self.assertIsNone(VERIFIER.pre_drop_reference(points, -1, 7))
        self.assertIsNone(VERIFIER.pre_drop_reference(points, 0, 6))
        for role in ("engine", "sampler"):
            points[3]["processes"][role]["rss_bytes"] = 60 * 1024**2
        self.assertIsNone(VERIFIER.pre_drop_reference(points, -1, 4))
        self.assertEqual(self.rss_result([60] * 8, 60)["classification"], "persistent-growth")

    def test_zero_baseline_allows_only_a_bounded_warmup_rebound(self):
        def reference(level):
            points = [
                {"wall_ns": index, "processes": {
                    role: {"rss_bytes": value * 1024**2} for role in VERIFIER.ROLES}}
                for index, value in enumerate([level, level, level, 54])
            ]
            return VERIFIER.pre_drop_reference(points, -1, 4)["sdk"]

        result = self.rss_result([60] * 8, 60, reference(60), baseline=0.0)
        self.assertEqual(result["classification"], "within-baseline")
        self.assertEqual(result["rss_guard"], "synchronized-warmup-drop")

        for rounds, level, reason in (
            ([44 + i / 4 for i in range(8)], 60, "full-series-monotonic"),
            ([44] * 3 + [48] * 5, 60, "clean-step-jump"),
            ([58] * 6 + [58.5, 59], 60, None),
            ([61] * 8, 60, None),
            ([65] * 8, 70, None),
        ):
            with self.subTest(rounds=rounds, pre_drop=level):
                result = self.rss_result(rounds, rounds[-1], reference(level), baseline=0.0)
                self.assertEqual(result["classification"], "persistent-growth")
                self.assertEqual(result.get("rss_guard"), reason)

    def test_full_series_growth_below_the_raw_limit(self):
        for rounds, reason in (([44 + i / 4 for i in range(8)], "full-series-monotonic"),
                               ([44] * 3 + [48] * 5, "clean-step-jump"),
                               ([44] * 9 + [48] * 39, "clean-step-jump")):
            result = self.rss_result(rounds, rounds[-1])
            self.assertEqual(result["original_classification"], "within-baseline")
            self.assertEqual(result["classification"], "persistent-growth")
            self.assertEqual(result["rss_guard"], reason)

    def test_late_spike_requires_cooldown_recovery(self):
        rounds = [54] * 7 + [70]
        result = self.rss_result(rounds, 54, baseline=0)
        self.assertEqual(result["classification"], "recovered")
        self.assertEqual(result["rss_guard"], "late-spike-recovered")
        self.assertNotIn("rss_guard", self.rss_result(rounds, 55, baseline=0))

    def test_bad_cooldown_sample_breaks_the_continuous_observation(self):
        def sample(time_ns):
            return {"wall_ns": time_ns, "monotonic_ns": time_ns, "clock_findings": [],
                    "volume_free_bytes": 100, "processes": {
                        role: {"pid": pid, "creation_time": 1, "rss_bytes": 100, "fds": 1}
                        for pid, role in enumerate(VERIFIER.ROLES, 1)},
                    "disk": {name: {"allocated_bytes": 0, "errors": []} for name in VERIFIER.runner.BUCKETS}}

        first = sample(1)
        owners = {role: first["processes"][role] for role in ("sdk", "engine")}
        VERIFIER.validate_samples([first], [sample(2)], owners, 100, 1)
        for fault in ("pid", "gap", "bucket"):
            cold = sample(2)
            if fault == "pid":
                cold["processes"]["sampler"]["pid"] += 1
            elif fault == "gap":
                cold["monotonic_ns"] += 1
            else:
                cold["disk"]["cache"]["errors"].append("unreadable")
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                VERIFIER.validate_samples([first], [cold], owners, 100, 1)

    def test_hard_limits_cover_middle_rounds_and_cooldown(self):
        def sample():
            return {"processes": {}, "comparable_storage": {}, "disk": {
                name: {"files": 2, "logical_bytes": 0, "allocated_bytes": 0}
                for name in ("instruments", "cache")}}

        identity = dict.fromkeys(VERIFIER.runner.MATCHED_IDENTITY_FIELDS, "same")
        identity["scope"] = "calibration"
        baseline = (identity, [], [[sample()] for _ in range(3)], [])
        for index in (3, 8):
            samples = [sample() for _ in range(16)]
            disk = samples[index]["disk"]
            disk["instruments"].update(files=17, logical_bytes=21 * 1024**2, allocated_bytes=21 * 1024**2)
            disk["cache"]["allocated_bytes"] = VERIFIER.runner.MAX_GROWTH
            formal = (identity, [], [[row] for row in samples[:8]], samples[8:])
            for comparable in (False, True):
                result = VERIFIER.compare(formal, baseline, comparable)
                for key in ("instruments.files", "instruments.logical_bytes", "instruments.allocated_bytes",
                            "cache.allocated_bytes"):
                    self.assertEqual(result[key]["classification"], "hard-limit")
                self.assertEqual(result["instruments.files"]["observed"], 17)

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
        index_reference = (4120, 0, 0)
        stable = VERIFIER.account_storage(point, [facts], 0, 4120, 1, index_reference)
        self.assertEqual(stable["backups.logical_bytes"], 8192)
        self.assertEqual(stable["coredata.logical_bytes"], 2528)
        core["logical_bytes"] += 1234
        self.assertEqual(
            VERIFIER.account_storage(point, [facts], 0, 4120, 1, index_reference)["coredata.logical_bytes"], 3762)
        with self.assertRaisesRegex(ValueError, "one frame per independently verified write"):
            VERIFIER.account_storage(point, [facts], 0, 4120, 0, index_reference)
        with self.assertRaisesRegex(ValueError, "actual verified replacements"):
            VERIFIER.account_storage(point, [], 0, 4120, 1, index_reference)
        core["file_bytes"][VERIFIER.CORE_LOGS[0]][0] = 65_537
        with self.assertRaisesRegex(ValueError, "above its maintenance threshold"):
            VERIFIER.account_storage(point, [facts], 0, 4120, 1, index_reference)

    def test_native_index_frames_require_the_exact_path_format_and_hour_limit(self):
        core = {"file_bytes": {VERIFIER.CORE_LOGS[0]: [2000, 4096],
                               "c/index-v2/main.db-wal": [12392, 16384]},
                "logical_bytes": 14848, "allocated_bytes": 24576}
        backups = {"file_bytes": {}, "logical_bytes": 0, "allocated_bytes": 0, "files": 0}
        middle = VERIFIER.NS * 3600
        point = {"wall_ns": middle, "disk": {"coredata": core, "backups": backups}}
        reference = (4120, 2, 0)
        self.assertEqual(
            VERIFIER.account_storage(point, [], 0, None, 0, reference)["coredata.logical_bytes"], 456)
        point["wall_ns"] = middle - 1
        with self.assertRaisesRegex(ValueError, "index WAL grew faster"):
            VERIFIER.account_storage(point, [], 0, None, 0, reference)
        point["wall_ns"] = middle
        core["file_bytes"]["c/index-v2/main.db-wal"][0] += 1
        with self.assertRaisesRegex(ValueError, "index WAL length"):
            VERIFIER.account_storage(point, [], 0, None, 0, reference)
        core["file_bytes"]["c/index-v2/main.db-wal"] = [12392, 128 * 1024]
        with self.assertRaisesRegex(ValueError, "index WAL allocation exceeds"):
            VERIFIER.account_storage(point, [], 0, None, 0, reference)
        core["file_bytes"]["c/index-v2/main.db-wal.other"] = core["file_bytes"].pop("c/index-v2/main.db-wal")
        with self.assertRaisesRegex(ValueError, "unexpected path"):
            VERIFIER.account_storage(point, [], 0, None, 0, reference)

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
            if sys.platform == "linux":
                self.assertIsInstance(rows[0]["sampler_released_allocator_pages"], bool)
            guarded = root / "guarded.jsonl"
            result = subprocess.run(
                command + ["--output", str(guarded), "--reserve-bytes", str(2**63)],
                check=False, timeout=10,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(guarded.read_text())["stop_reason"], "volume-free-space-floor")

    def test_touched_resident_growth_still_fails_the_original_rss_guard(self):
        code = """
import mmap
from pathlib import Path
import sys
import time

root = Path(sys.argv[1])
root.joinpath('ready').touch()
while not root.joinpath('allocate').exists():
    time.sleep(.02)
payload = mmap.mmap(-1, 16 * 1024**2)
for offset in range(0, len(payload), mmap.PAGESIZE):
    payload[offset] = 1
root.joinpath('allocated').touch()
while not root.joinpath('exit').exists():
    time.sleep(.02)
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            child = subprocess.Popen([sys.executable, "-c", code, str(root)])

            def wait_for_file(name):
                deadline = time.monotonic() + 7
                while not (root / name).exists():
                    self.assertIsNone(child.poll())
                    self.assertLess(time.monotonic(), deadline, f"memory control did not report {name}")
                    time.sleep(.02)

            try:
                wait_for_file("ready")
                process = SAMPLER.psutil.Process(child.pid)
                created = process.create_time()
                before = SAMPLER.process_sample(process, created)["rss_bytes"]
                (root / "allocate").touch()
                wait_for_file("allocated")
                grown = SAMPLER.process_sample(process, created)["rss_bytes"]
                self.assertGreaterEqual(grown - before, 14 * 1024**2)
                stable_windows = [[before], [before], [before]]
                grown_windows = [[grown], [grown], [grown]]
                stable = SAMPLER.assess_tail_windows(stable_windows, stable_windows, [before], 4096, 2**63)
                increased = SAMPLER.assess_tail_windows(stable_windows, grown_windows, [grown], 4096, 2**63)
                self.assertEqual(stable["classification"], "within-baseline")
                self.assertEqual(increased["classification"], "persistent-growth")
            finally:
                (root / "exit").touch()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
            self.assertEqual(child.returncode, 0)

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
                with open(path, "ab") as output:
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
            real_stat = os.stat
            removed = []

            def disappearing(path, *flags, **options):
                if isinstance(path, (str, os.PathLike)) and Path(path) == moving and not removed:
                    moving.unlink()
                    removed.append(True)
                return real_stat(path, *flags, **options)

            with patch.object(os, "stat", disappearing):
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
