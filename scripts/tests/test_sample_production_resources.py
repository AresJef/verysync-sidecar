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
    def test_calibration_identity_allows_only_same_image_linux_kernel_variation(self):
        verify = VERIFIER.runner.verify_calibration_identity
        prior = dict.fromkeys(VERIFIER.runner.MATCHED_IDENTITY_FIELDS, "same")
        prior.update(scope="calibration", platform="Linux", runner_image_version="20261129.29.1",
                     platform_release="6.8-aws", platform_version="AWS", page_size=4096)
        current = dict(prior, scope="hosted", platform_release="6.8-azure", platform_version="Azure")
        verify(current, prior)
        with self.assertRaises(ValueError):
            verify(dict(current, scope="local", rounds=48), prior)
        with self.assertRaises(ValueError):
            verify(current, dict(prior, scope="hosted"))
        for change in ({"runner_image_version": "new"}, {"page_size": 16384}, {"tree": "changed"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify(current | change, prior)
        for change in ({"runner_image_version": None}, {"runner_image_version": ""},
                       {"platform": "Darwin"}, {"platform": "Windows"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                verify(current | change, prior | change)

    def test_page_size_requires_matching_positive_integers_or_two_legacy_runs(self):
        verify = VERIFIER.runner.verify_calibration_identity
        legacy = dict.fromkeys(VERIFIER.runner.MATCHED_IDENTITY_FIELDS, "same")
        legacy.update(platform="Darwin", architecture="arm64", scope="calibration")
        new = dict(legacy, page_size=16384)
        verify(dict(legacy, scope="local"), legacy)
        verify(dict(new, scope="local"), new)
        self.assertEqual(VERIFIER.page_size(legacy), 16384)
        self.assertEqual(VERIFIER.page_size(dict(legacy, architecture="x86_64")), 4096)
        for current, prior in ((legacy, new), (new, legacy)):
            with self.assertRaises(ValueError):
                verify(dict(current, scope="local"), prior)
        for invalid in (0, -1, False, True, "16384", 16384.0, None):
            bad = dict(new, page_size=invalid)
            with self.subTest(value=invalid):
                with self.assertRaises(ValueError):
                    verify(dict(bad, scope="local"), bad)
                with self.assertRaises(ValueError):
                    VERIFIER.page_size(bad)

    def test_required_heap_events_and_pre_shutdown_recovery(self):
        active = {"live_rust_allocations": 459, "live_rust_requested_bytes": 391440}
        normal = {"live_rust_allocations": 545, "live_rust_requested_bytes": 406956}
        retained = {"live_rust_allocations": 547, "live_rust_requested_bytes": 439724}
        for incomplete in (([{}], [normal], [normal]), ([active], [{}], [normal]),
                           ([active], [normal], [{}]), ([active], [normal], []),
                           ([active], [normal], [normal, normal])):
            with self.assertRaises(ValueError):
                VERIFIER.heap_reference(*incomplete, required=True)
        self.assertEqual(VERIFIER.heap_reference([{}], [{}], [], required=False), {})

        def run(scope, completed, cooled):
            result = self.resource_run(scope, [0] * (len(completed) + 1))
            heap = VERIFIER.heap_reference([active] * len(completed), completed, cooled, required=bool(cooled))
            result[0]["resource_reference"].update(heap)
            return result

        for cooled, expected in (([retained], "persistent-growth"), ([normal], "recovered"),
                                 ([], "needs-cooldown")):
            baseline = run("calibration", [normal] * 3, [normal] if cooled else [])
            formal = run("hosted", [normal] * 3 + [retained] * 5, cooled)
            results = self.judge(formal, baseline)
            for key in VERIFIER.RUST_METRICS:
                self.assertEqual(results["sdk." + key]["classification"], expected)
                if not cooled:
                    self.assertEqual(VERIFIER.window_metrics(formal, False)[-1]["sdk." + key], [])

    def test_sustained_descriptor_growth_survives_noisy_calibration(self):
        for field in ("fds", "handles"):
            original = SAMPLER.assess_tail_windows([[0], [2], [0]], [[2]] * 3, [2], 1, 2**63)
            self.assertEqual(original["tolerance"], 2)
            for cold, expected in ((2, "persistent-growth"), (1, "within-baseline"), (None, "within-baseline")):
                result = VERIFIER.guard_counter("sdk." + field, original, [0] * 3 + [2] * 5, cold, original)
                self.assertEqual(result["classification"], expected)
        negative = SAMPLER.assess_tail_windows([[-97]] * 3, [[-95]] * 3, [-95], 1, 2**63)
        result = VERIFIER.guard_counter("engine.handles", negative, [-95] * 8, -95, negative)
        self.assertEqual(result["descriptor_guard"], "no-net-growth")

    def test_new_observation_contract_rejects_missing_and_invalid_samples(self):
        validate = VERIFIER.validate_observations
        identity = dict(platform="Darwin", scope="hosted", page_size=16384)
        processes = {role: {"phys_footprint_bytes": 65536} for role in VERIFIER.ROLES}
        point = {"processes": processes, "sampler_allocated_blocks": 50000}
        validate(identity, [point])
        validate(dict(identity, scope="smoke"), [{"processes": processes}])
        validate({"platform": "Darwin"}, [{}])
        with self.assertRaises(ValueError):
            validate(identity, [{"processes": processes}])
        with self.assertRaises(ValueError):
            validate(identity, [dict(point, processes={role: {} for role in VERIFIER.ROLES})])
        for role in VERIFIER.ROLES:
            for bad in ({}, {"phys_footprint_bytes": 0}, {"phys_footprint_bytes": True}):
                partial = dict(point, processes=processes | {role: bad})
                with self.subTest(role=role, bad=bad), self.assertRaises(ValueError):
                    validate(identity, [point, partial, point])

    def resource_run(self, scope, rss, *, handles=119, descriptor_delta=-1, footprint=None,
                     allocations=None, requested=None, blocks=None, platform="Darwin",
                     role="sdk", warm_blocks=50000):
        # Last value is cooldown. Exercise both comparison tables and the final guards.
        identity = dict.fromkeys(VERIFIER.runner.MATCHED_IDENTITY_FIELDS, "same")
        reference = {"warm_rss_bytes": {role: 0}, "pre_drop_rss_bytes": None,
                     "warm_descriptors": {role: handles}}
        identity.update(scope=scope, architecture="arm64", platform=platform, resource_reference=reference)
        count = len(rss)
        if allocations is not None:
            reference["warm_heap"] = dict.fromkeys(VERIFIER.RUST_METRICS, 0)
            reference["heap_windows"] = [
                {"live_rust_allocations": a, "live_rust_requested_bytes": b}
                for a, b in zip(allocations, requested, strict=True)]
        if footprint is not None:
            reference["warm_phys_footprint"] = {role: 0}
        if blocks is not None:
            reference["warm_sampler_allocated_blocks"] = warm_blocks
        windows = []
        for index in range(count):
            values = {"rss_bytes": rss[index], "handles": handles + descriptor_delta}
            if footprint is not None:
                values["phys_footprint_bytes"] = footprint[index]
            point = {"processes": {role: values}, "reference": reference,
                     "warm_rss_bytes": reference["warm_rss_bytes"], "disk": {}}
            if blocks is not None:
                point["sampler_allocated_blocks"] = warm_blocks + blocks[index]
            windows.append([point] * 10)
        return identity, [], windows[:-1], windows[-1]

    def judge(self, formal, baseline):
        original = VERIFIER.compare(formal, baseline, True)
        raw = VERIFIER.compare(formal, baseline, False)
        return VERIFIER.guarded_comparisons(formal, original, raw, baseline)

    def test_page_quantization_and_descriptor_offsets(self):
        baseline = self.resource_run("calibration", [0] * 4)
        formal = self.resource_run("hosted", [16384] * 9, handles=125)
        results = self.judge(formal, baseline)
        self.assertEqual(results["sdk.rss_bytes"]["classification"], "within-baseline")
        self.assertEqual(results["sdk.handles"]["classification"], "within-baseline")
        self.assertEqual(VERIFIER.compare(formal, baseline, False)["sdk.handles"]["final_medians"], [124] * 3)
        leak = self.resource_run("hosted", [16384 * i for i in range(9)], handles=125, descriptor_delta=2)
        for result in self.judge(leak, baseline).values():
            self.assertEqual(result["classification"], "persistent-growth")
        negative = self.resource_run("calibration", [0] * 4, descriptor_delta=-4)
        self.assertEqual(self.judge(formal, negative)["sdk.handles"]["descriptor_guard"], "no-net-growth")

    def test_actual_mac_sdk_series_and_structured_rises(self):
        for page, warm, control, values in (
            (4096, 7925760, [7954432, 8015872, 8019968],
             [7950336, 7958528, 7962624, 7962624, 8003584, 8007680, 8011776, 8019968]),
            (16384, 9666560, [9699328, 9699328, 9781248],
             [9666560, 9666560, 9666560, 9748480, 9748480, 9764864, 9797632, 9814016]),
        ):
            cal_warm = 7942144 if page == 4096 else 9502720
            original = SAMPLER.assess_tail_windows([[v - cal_warm] for v in control],
                                                  [[v - warm] for v in values], [values[-1] - warm], page, 2**63)
            raw = SAMPLER.assess_tail_windows([[v] for v in control], [[v] for v in values],
                                             [values[-1]], page, 2**63)
            result = VERIFIER.guard_rss(original, raw, values, values[-1], warm, None, page)
            self.assertEqual(result["classification"], "within-baseline")
        for values in ([54 + i / 4 for i in range(8)], [54] * 3 + [55] * 5):
            result = self.rss_result(values, values[-1], baseline=6)
            self.assertEqual(result["classification"], "persistent-growth")
            self.assertGreaterEqual(result["rise_bytes"], VERIFIER.MIB)

    def test_heap_counters_are_independent_gates_and_only_explain_bounded_rss(self):
        mib = VERIFIER.MIB
        baseline = self.resource_run("calibration", [0] * 4, allocations=[0] * 4, requested=[0] * 4)
        for key in VERIFIER.RUST_METRICS:
            for growth in (list(range(9)), [8192] * 9):
                formal = self.resource_run("hosted", [0] * 9,
                                           allocations=growth if key.endswith("allocations") else [0] * 9,
                                           requested=growth if key.endswith("bytes") else [0] * 9)
                result = self.judge(formal, baseline)
                self.assertEqual(result["sdk." + key]["classification"], "persistent-growth")
                self.assertEqual(result["sdk.rss_bytes"]["classification"], "within-baseline")
        for rss, expected in (([2 * mib] * 9, "within-baseline"), ([2 * mib + 1] * 9, "persistent-growth"),
                              ([0] * 3 + [mib] * 6, "persistent-growth"),
                              ([i * 32768 for i in range(9)], "persistent-growth"),
                              ([2**63] * 9, "hard-limit")):
            formal = self.resource_run("hosted", rss, allocations=[0] * 9, requested=[0] * 9)
            result = self.judge(formal, baseline)["sdk.rss_bytes"]
            self.assertEqual(result["classification"], expected)
            if expected == "within-baseline":
                self.assertEqual(result["rss_guard"], "allocator-verified-os-retention")

    def test_negative_center_bounds_both_virtual_machine_warm_levels(self):
        mib = VERIFIER.MIB
        original = {"classification": "persistent-growth", "baseline": -4 * mib, "tolerance": 4096}
        raw = dict(original, baseline=60 * mib)
        for warm, peak, expected in ((63 * mib, 60 * mib + 262144, "within-baseline"),
                                     (96 * mib, 94 * mib, "persistent-growth"),
                                     (63 * mib, 63 * mib + 4096, "persistent-growth")):
            result = VERIFIER.guard_rss(original, raw, [peak] * 8, peak, warm, warm + mib)
            self.assertEqual(result["classification"], expected)
            if expected == "within-baseline":
                self.assertEqual(result["rss_guard"], "no-net-growth")

    def test_sampler_small_offsets_require_raw_headroom_and_no_climb(self):
        baseline = self.resource_run("calibration", [0] * 4, blocks=[0] * 4)
        for blocks, headroom, expected in (
            ([2] * 9, 8, "within-baseline"), ([4] * 9, 8, "within-baseline"),
            ([5] * 9, 8, "persistent-growth"), ([2] * 8 + [5], 8, "persistent-growth"),
            ([0] * 5 + [2, 3, 4, 4], 8, "persistent-growth"),
            (list(range(-3, 5)) + [4], 8, "persistent-growth"), ([2] * 9, 0, "persistent-growth"),
        ):
            formal = self.resource_run("hosted", [0] * 9, blocks=blocks, warm_blocks=50000 - headroom)
            result = self.judge(formal, baseline)["sampler.allocated_blocks"]
            self.assertEqual(result["classification"], expected, blocks)
            if expected == "within-baseline":
                self.assertEqual(result["counter_guard"], "raw-within-baseline-flat")

    def test_sdk_footprint_requires_both_live_counters_and_bounded_retention(self):
        mib = VERIFIER.MIB
        baseline = self.resource_run("calibration", [0] * 4, footprint=[0] * 4,
                                     allocations=[0] * 4, requested=[0] * 4)
        for footprint, count, size, expected in (
            ([212992] * 9, 1, 64, "within-baseline"), ([2 * mib] * 9, 1, 64, "within-baseline"),
            ([212992] * 9, 2, 64, "persistent-growth"), ([212992] * 9, 1, 8192, "persistent-growth"),
            ([2 * mib + 1] * 9, 1, 64, "persistent-growth"), ([16 * mib] * 9, 1, 64, "persistent-growth"),
            ([i * 32768 for i in range(9)], 1, 64, "persistent-growth"),
            ([0] * 3 + [mib] * 6, 1, 64, "persistent-growth"), ([2**63] * 9, 1, 64, "hard-limit"),
        ):
            formal = self.resource_run("hosted", [3 * mib] * 9, footprint=footprint,
                                       allocations=[count] * 9, requested=[size] * 9)
            results = self.judge(formal, baseline)
            result = results["sdk.phys_footprint_bytes"]
            self.assertEqual(result["classification"], expected, footprint)
            if expected == "within-baseline":
                self.assertEqual(result["rss_guard"], "allocator-verified-os-retention")
                self.assertEqual(results["sdk.rss_bytes"]["classification"], "persistent-growth")

    def test_stationary_footprint_cannot_clear_engine_rss_growth(self):
        page = 16384

        def engine_run(scope, rss_pages, footprint_pages):
            return self.resource_run(scope, [n * page for n in rss_pages], role="engine",
                                     footprint=[n * page for n in footprint_pages])

        baseline = engine_run("calibration", [0] * 4, [1, 1, 2, 2])
        for pages, guard in (([0] * 3 + [128] * 6, "clean-step-jump"),
                             (list(range(16, 129, 16)) + [128], "full-series-monotonic")):
            results = self.judge(engine_run("hosted", pages, [3] * 9), baseline)
            self.assertEqual(results["engine.phys_footprint_bytes"]["rss_guard"],
                             "stationary-single-page-offset")
            self.assertEqual(results["engine.rss_bytes"]["classification"], "persistent-growth")
            self.assertEqual(results["engine.rss_bytes"]["rss_guard"], guard)

    def test_noisy_negative_block_center_cannot_raise_four_block_cap(self):
        baseline = self.resource_run("calibration", [0] * 4, blocks=[0, -2, -4, -4])
        for values in ([0, 1, 2, 3, 4, 5, 5, 5, 5], [5] * 9, [4] * 9, [5] * 8 + [6]):
            with self.subTest(values=values):
                formal = self.resource_run("hosted", [0] * 9, blocks=values, warm_blocks=49992)
                name = "sampler.allocated_blocks"
                raw = VERIFIER.compare(formal, baseline, False)[name]
                self.assertEqual(raw["classification"], "within-baseline")
                result = self.judge(formal, baseline)[name]
                self.assertEqual((result["baseline"], result["tolerance"]), (-2, 6))
                expected = "within-baseline" if max(values) == 4 else "persistent-growth"
                self.assertEqual(result["classification"], expected)

    def test_noisy_negative_footprint_center_cannot_raise_two_mib_cap(self):
        page = 16384

        def sdk_run(scope, pages):
            values = [(400 + n) * page for n in pages]
            run = self.resource_run(scope, [0] * len(values), footprint=values,
                                    allocations=[1] * len(values), requested=[64] * len(values))
            run[0]["resource_reference"]["warm_phys_footprint"]["sdk"] = 400 * page
            return run

        baseline = sdk_run("calibration", [0, -48, -96, -96])
        for pages in ([0, 12, 36, 55, 90, 129, 129, 129, 129], [129] * 9, [128] * 9):
            with self.subTest(pages=pages):
                result = self.judge(sdk_run("hosted", pages), baseline)["sdk.phys_footprint_bytes"]
                self.assertEqual((result["baseline"], result["tolerance"]), (-48 * page, 144 * page))
                if max(pages) == 128:
                    self.assertEqual(result["rss_guard"], "allocator-verified-os-retention")
                    self.assertEqual(result["classification"], "within-baseline")
                else:
                    self.assertEqual(result["classification"], "persistent-growth")

        # RSS retains its existing calibration-dependent allowance.
        baseline = self.resource_run("calibration", [400 * page, 352 * page, 304 * page, 304 * page],
                                     allocations=[0] * 4, requested=[0] * 4)
        formal = self.resource_run("hosted", [529 * page] * 9, allocations=[1] * 9, requested=[64] * 9)
        for run in (baseline, formal):
            run[0]["resource_reference"]["warm_rss_bytes"]["sdk"] = 400 * page
        self.assertEqual(self.judge(formal, baseline)["sdk.rss_bytes"]["rss_guard"],
                         "allocator-verified-os-retention")

    def test_stationary_footprint_uses_calibration_max_and_all_nine_windows(self):
        page = 16384
        baseline = self.resource_run("calibration", [0] * 4, footprint=[page, page, 2 * page, 9 * page])
        for pages, expected in (([3] * 9, "within-baseline"), ([2] + [3] * 8, "persistent-growth"),
                                ([3] * 8 + [4], "persistent-growth"), ([4] * 9, "persistent-growth")):
            formal = self.resource_run("hosted", [0] * 9, footprint=[n * page for n in pages])
            result = self.judge(formal, baseline)["sdk.phys_footprint_bytes"]
            self.assertEqual(result["classification"], expected, pages)
            if expected == "within-baseline":
                self.assertEqual(result["rss_guard"], "stationary-single-page-offset")
        baseline = self.resource_run("calibration", [0] * 4, footprint=[3 * page, 3 * page, 4 * page, 0])
        formal = self.resource_run("hosted", [0] * 9, footprint=[5 * page] * 9)
        self.assertEqual(self.judge(formal, baseline)["sdk.phys_footprint_bytes"]["classification"],
                         "persistent-growth")

    def test_blocks_and_footprint_are_independent_gates(self):
        mib = VERIFIER.MIB
        baseline = self.resource_run("calibration", [0] * 4, blocks=[0] * 4, footprint=[0] * 4)
        formal = self.resource_run("hosted", [0] * 9, blocks=[2] * 9, footprint=[mib] * 9)
        result = self.judge(formal, baseline)
        for name in ("sampler.allocated_blocks", "sdk.phys_footprint_bytes"):
            self.assertEqual(result[name]["classification"], "persistent-growth")
        for amount, expected in ((4 * mib, "within-baseline"), (4 * mib + 1, "persistent-growth")):
            formal = self.resource_run("hosted", [amount] * 9, blocks=[1] * 9, footprint=[0] * 9)
            results = self.judge(formal, baseline)
            self.assertEqual(results["sdk.rss_bytes"]["classification"], expected)
            if expected == "within-baseline":
                self.assertEqual(results["sdk.rss_bytes"]["rss_guard"], "darwin-phys-footprint-verified")
        growth = {"classification": "persistent-growth", "baseline": 0, "tolerance": 4096}
        for amount, expected in ((mib, "within-baseline"), (mib + 1, "persistent-growth")):
            result = VERIFIER.verify_retention("sampler", growth, results, [amount] * 8, amount, 0, "Linux")
            self.assertEqual(result["classification"], expected)

    @unittest.skipUnless(sys.platform == "darwin", "requires Darwin reusable pages")
    def test_real_reusable_pages_distinguish_residency_from_footprint(self):
        import ctypes
        import mmap

        process = SAMPLER.psutil.Process()
        created = process.create_time()
        with patch.object(SAMPLER, "pid_rusage", return_value=-1):
            self.assertNotIn("phys_footprint_bytes", SAMPLER.process_sample(process, created))
        size = 16 * VERIFIER.MIB
        before = SAMPLER.process_sample(process, created)
        with mmap.mmap(-1, size, flags=mmap.MAP_PRIVATE | mmap.MAP_ANON) as memory:
            for offset in range(0, size, mmap.PAGESIZE):
                memory[offset] = 1
            populated = SAMPLER.process_sample(process, created)
            for key in ("rss_bytes", "phys_footprint_bytes"):
                self.assertAlmostEqual(populated[key] - before[key], size, delta=VERIFIER.MIB)
            baseline = self.resource_run("calibration", [0] * 4, footprint=[0] * 4)
            held = SAMPLER.process_sample(process, created)
            retained = held["phys_footprint_bytes"] - before["phys_footprint_bytes"]
            self.assertGreater(retained, 15 * VERIFIER.MIB)
            formal = self.resource_run("hosted", [size] * 9, footprint=[retained] * 9)
            self.assertEqual(self.judge(formal, baseline)["sdk.phys_footprint_bytes"]["classification"],
                             "persistent-growth")
            address = ctypes.addressof(ctypes.c_char.from_buffer(memory))
            madv_free_reusable = 7
            self.assertEqual(ctypes.CDLL(None).madvise(ctypes.c_void_p(address), ctypes.c_size_t(size),
                                                      madv_free_reusable), 0)
            freed = SAMPLER.process_sample(process, created)
            self.assertGreater(freed["rss_bytes"] - before["rss_bytes"], 15 * VERIFIER.MIB)
            self.assertAlmostEqual(freed["phys_footprint_bytes"], before["phys_footprint_bytes"],
                                   delta=VERIFIER.MIB)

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
