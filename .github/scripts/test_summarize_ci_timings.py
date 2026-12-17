"""Exercise both offline timing output formats with synthetic exports."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("summarize-ci-timings.py")


def stamp(second):
    return f"2026-01-01T00:00:{second:02d}Z"


def job(start, end, name="test", labels=("macOS-15",)):
    return dict(name=name, status="completed", conclusion="success", labels=labels,
                created_at=stamp(0), started_at=stamp(start), completed_at=stamp(end),
                runner_name="sensitive", steps=[])


class TimingTests(unittest.TestCase):
    def invoke(self, *exports, options=()):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for i, data in enumerate(exports):
                path = Path(directory) / f"{i}.json"
                path.write_text(json.dumps(data), encoding="utf-8")
                paths.append(path)
            result = subprocess.run([sys.executable, "-B", "-S", SCRIPT, *paths, *options],
                                    capture_output=True, text=True, timeout=10)
        self.assertNotIn("sensitive", result.stdout + result.stderr)
        return result

    def test_mixed_exports_and_half_open_intervals(self):
        first = job(1, 5)
        first["steps"] = [dict(name="build", conclusion="success", started_at=stamp(2),
                               completed_at=stamp(4), url="sensitive")]
        jobs = [job(2, 6), job(5, 7, "macos-14", []), job(3, 8, labels=["ubuntu"]),
                dict(job(9, 9), conclusion="cancelled"),
                dict(job(20, 20, labels=["windows"]), conclusion="cancelled")]
        result = self.invoke({"jobs": [first]}, jobs)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        rows = summary.pop("jobs")
        self.assertEqual(summary, dict(total_jobs=6, reused_job_count=0, macos_job_count=4, peak_macos_concurrency=2,
                                       max_macos_queued_seconds=9, macos_zero_step_cancelled_count=1))
        self.assertEqual(rows[0], dict(name="test", status="completed", conclusion="success",
                                       queued_seconds=1, run_seconds=4, total_seconds=5,
                                       zero_step_cancelled=False, reused_from_earlier_attempt=False,
                                       steps=[dict(name="build", conclusion="success", run_seconds=2)]))
        self.assertTrue(rows[-1]["zero_step_cancelled"])
        result = self.invoke([first], options=("--format", "text"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("peak_macos_concurrency = 1", result.stdout)
        self.assertIn("build", result.stdout)
        self.assertNotIn("macOS-15", result.stdout)

    def test_cancelled_without_steps_does_not_occupy_a_macos_runner(self):
        step = dict(name="build", conclusion="success", started_at=stamp(2), completed_at=stamp(4))
        running = dict(job(1, 5), steps=[step])
        cancelled = dict(job(0, 6, "unassigned"), conclusion="cancelled", steps=[])
        result = self.invoke([running, cancelled])
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["macos_job_count"], 2)
        self.assertEqual(summary["macos_zero_step_cancelled_count"], 1)
        self.assertEqual(summary["peak_macos_concurrency"], 1)
        self.assertTrue(summary["jobs"][1]["zero_step_cancelled"])
        self.assertEqual(summary["jobs"][1]["total_seconds"], 6)

    def test_rerun_separates_reused_jobs_in_both_formats(self):
        reused = [dict(job(1, 8), created_at=stamp(9)), dict(job(2, 6), created_at=stamp(3)),
                  dict(job(4, 4, labels=["ubuntu"]), created_at=stamp(9))]
        for fresh, peak in [(job(3, 7), 1), (dict(job(3, 7), conclusion="cancelled"), 0)]:
            jobs = reused + [fresh]
            result = self.invoke(jobs)
            self.assertEqual(result.returncode, 0, result.stderr)
            summary = json.loads(result.stdout)
            self.assertEqual(summary["reused_job_count"], 3)
            self.assertEqual(summary["peak_macos_concurrency"], peak)
            self.assertEqual(summary["max_macos_queued_seconds"], 3)
            for row in summary["jobs"][:-1]:
                self.assertTrue(row["reused_from_earlier_attempt"])
                self.assertIsNone(row["queued_seconds"])
                self.assertEqual(row["total_seconds"], row["run_seconds"])
            current = summary["jobs"][-1]
            self.assertFalse(current["reused_from_earlier_attempt"])
            self.assertEqual(current["queued_seconds"], 3)
            self.assertEqual(current["run_seconds"], 4)
            result = self.invoke(jobs, options=("--format", "text"))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("reused_job_count = 3", result.stdout)
            self.assertEqual(result.stdout.count("queued_seconds=null"), 3)
            self.assertEqual(result.stdout.count("reused_from_earlier_attempt=true"), 3)

    def test_required_job_and_step_fields_in_both_formats(self):
        step = dict(name="build", conclusion="success", started_at=stamp(2), completed_at=stamp(3))
        cancelled = dict(job(1, 5), conclusion="cancelled", steps=[step])
        for output in ("json", "text"):
            options = ("--format", output)
            for scope, fields in (("job", cancelled.keys() - {"runner_name"}), ("step", step)):
                for field in sorted(fields):
                    with self.subTest(output=output, scope=scope, field=field):
                        incomplete = dict(cancelled, steps=[step.copy()])
                        record = incomplete if scope == "job" else incomplete["steps"][0]
                        del record[field]
                        result = self.invoke([job(1, 2)], [incomplete], options=options)
                        self.assertEqual(result.returncode, 1)
                        self.assertEqual(result.stdout, "")
                        self.assertEqual(result.stderr,
                                         "Invalid jobs export. Check job fields and UTC timestamps.\n")

            for steps, expected in (([], 1), ([step], 0)):
                with self.subTest(output=output, expected=expected):
                    result = self.invoke([dict(cancelled, steps=steps)], options=options)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if output == "json":
                        summary = json.loads(result.stdout)
                        self.assertEqual(summary["macos_zero_step_cancelled_count"], expected)
                        self.assertEqual(summary["jobs"][0]["zero_step_cancelled"], bool(expected))
                    else:
                        self.assertIn(f"macos_zero_step_cancelled_count = {expected}", result.stdout)

    def test_invalid_exports_never_emit_partial_results(self):
        missing = job(1, 5)
        del missing["created_at"]
        for data in [
            {}, {"jobs": {}}, [missing], [job(3, 2)], [dict(job(3, 2), created_at=stamp(5))],
            [dict(job(1, 2), completed_at="sensitive")],
            [dict(job(1, 2), started_at="2026-01-01T00:00:01+01:00")],
            [dict(job(1, 2), steps=[job(2, 1)])],
        ]:
            with self.subTest(data=data):
                result = self.invoke([job(1, 2)], data)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("Invalid jobs export", result.stderr)


if __name__ == "__main__":
    unittest.main()
