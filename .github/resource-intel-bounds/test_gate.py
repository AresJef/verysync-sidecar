"""Reject claims that cannot meet the Intel-only bounded-evidence gate."""
import copy
from contextlib import redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import measure_cycles as cycles

from measure_cycles import qualify
from rss_limits import arithmetic_controls


class IntelEvidence(unittest.TestCase):
    def setUp(self):
        sha = "1" * 40
        tree = "2" * 40
        engine = "3" * 64
        protocol = "4" * 64
        checkout = {"resource_input_digest": "5" * 64, "collected_attempt": 2, "run_id": "123"}
        self.identity = (sha, tree, protocol, engine, checkout)
        self.policy = {
            "scenarios": {"idle": {"repeats": 1}},
            "quality": {
                "minimum_measured_snapshots": 25, "maximum_sample_gap_ns": 50_000_000,
                "maximum_metric_read_fraction": 0.05, "maximum_boundary_overspan_fraction": 0.05,
            },
        }
        self.original = {
            "source": {"source_commit": sha, "source_tree": tree, **checkout},
            "protocol_sha256": protocol, "events": [{"engine_sha256": engine}], "interval_ms": 10,
        }
        bound = {
            "confirmed_in_window_samples": 29, "lower_rss_bytes": 4_194_304,
            "upper_rss_bytes": 4_198_400, "prior_lifetime_rss_bytes": 4_198_400,
            "boundary_read_duration_ns": 2000,
        }
        self.case = {
            "scenario": "idle", "repeats": 1, "registered_elapsed_ns": 2_000_000_000,
            "peak_read_overspan_ns": 3_000_000,
            "native_outcome": dict.fromkeys((
                "all_actual_bytes_verified", "normal_owned_tree_exit", "source_config_identity_unchanged",
            ), True),
            "v33_quality": {"status": "INSUFFICIENT", "errors": [],
                "insufficient": ["sampling gap exceeded coverage limit"], "max_sample_gap_ns": 100_000_000,
                "metric_read_fraction": 0.02},
            "roles": {"controller": bound, "engine": copy.deepcopy(bound)},
        }

    def verdict(self):
        return qualify(self.original, self.case, self.policy, self.identity)["status"]

    def test_a_gap_alone_still_needs_both_process_bounds(self):
        self.assertEqual(self.verdict(), "VALID_BOUNDED_RSS")
        self.case["roles"]["controller"]["upper_rss_bytes"] = None
        self.assertEqual(self.verdict(), "INSUFFICIENT")
        self.case["roles"].pop("controller")
        with self.assertRaisesRegex(RuntimeError, "roles"):
            self.verdict()

    def test_retains_non_gap_coverage_failures(self):
        self.case["v33_quality"]["insufficient"].append("insufficient measured or baseline observations")
        self.assertEqual(self.verdict(), "INSUFFICIENT")

    def test_requires_the_exact_source_engine_and_protocol(self):
        for field, update in (
            ("protocol_sha256", "0" * 64), ("events", [{"engine_sha256": "0" * 64}]),
            ("source", dict(self.original["source"], collected_attempt=1)),
            ("source", dict(self.original["source"], resource_input_digest="7" * 64)),
            ("source", dict(self.original["source"], source_commit="0" * 40)),
        ):
            with self.subTest(field=field):
                saved = self.original[field]
                self.original[field] = update
                with self.assertRaisesRegex(RuntimeError, "differs"):
                    self.verdict()
                self.original[field] = saved

    def test_failed_native_exit_cannot_qualify(self):
        self.case["native_outcome"]["normal_owned_tree_exit"] = False
        with self.assertRaisesRegex(RuntimeError, "cleanup"):
            self.verdict()

    def test_attempt_two_replays_all_six_cycles_and_records_the_actual_run(self):
        root = Path(__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location("metrics", root / ".github/scripts/measure-native-resources.py")
        metrics = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(metrics)
        with patch.dict(os.environ, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2"):
            checkout = metrics.checkout_identity()
            cycles.check_attempt("123", 2, checkout)
            for value in ["0", "-1", "two"]:
                with patch.dict(os.environ, GITHUB_RUN_ATTEMPT=value), self.assertRaises(ValueError):
                    metrics.checkout_identity()
        for attempt in [0, -1, "2", 1, 3]:
            with self.assertRaises(ValueError):
                cycles.check_attempt("123", attempt, checkout)
        for attempt in [1, 2, 3]:
            cycles.check_attempt("123", attempt, dict(checkout, collected_attempt=attempt))

        protocol = cycles.load(metrics.PROTOCOL)
        profile = "macos-amd64-standard"
        engine = metrics.engine_digest(profile)
        identity = (checkout["source_commit"], checkout["source_tree"], cycles.digest(metrics.PROTOCOL),
                    engine, checkout)
        captured = {}
        def capture(args, folder, stage, scenario, policy):
            case = copy.deepcopy(self.case)
            case["scenario"] = scenario
            for index, role in enumerate(case["roles"].values()):
                role["identity"] = {"pid": len(captured) * 2 + index, "birth_us": 1}
            captured[folder] = {"case": case, "nonce": len(captured), "controller_sha256": "a" * 64,
                                "frozen_native_reader_sha256": "b" * 64,
                                "quality": {"status": "VALID_BOUNDED_RSS", "original_gap_limit_exceeded": True}}
            return captured[folder]

        with tempfile.TemporaryDirectory() as name, redirect_stdout(io.StringIO()):
            evidence = Path(name)
            args = SimpleNamespace(evidence=evidence, report=evidence / "resource-report.json",
                                   contract=Path(__file__).with_name("intel-contract.json"),
                                   identity=identity, run_id="123", run_attempt=2, metrics=metrics)
            with patch.object(cycles, "capture_case", capture):
                self.assertEqual(cycles.collect(args, protocol, []), 0)
            with patch.object(cycles, "read_case", side_effect=lambda path, *_: captured[path]):
                self.assertEqual(cycles.verify_collection(args, protocol, []), 0)
            report = cycles.load(args.report)
            self.assertEqual(report["performance"], "PASS")
            self.assertEqual(report["accepted_cycles"], {"formal": 4, "independent": 2})
            state = cycles.load(evidence / "collection-state.json")
            expected = metrics.report_identity(checkout, profile, state["started_unix"])
            for key, value in expected.items():
                self.assertEqual(report[key], value)
            args.run_attempt = 1
            with self.assertRaisesRegex(RuntimeError, "attempt"):
                cycles.verify_collection(args, protocol, [])
            args.run_attempt = 2
            state["attempts"].pop()
            cycles.save(evidence / "collection-state.json", state)
            with patch.object(cycles, "read_case", side_effect=lambda path, *_: captured[path]):
                with self.assertRaisesRegex(RuntimeError, "missing"):
                    cycles.verify_collection(args, protocol, [])

    def test_controls_refuse_hidden_and_visible_overshoots(self):
        arithmetic_controls()


if __name__ == "__main__":
    unittest.main()
