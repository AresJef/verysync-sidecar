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
        self.assertEqual(summary, dict(total_jobs=6, macos_job_count=4, peak_macos_concurrency=2,
                                       max_macos_queued_seconds=9, macos_zero_step_cancelled_count=1))
        self.assertEqual(rows[0], dict(name="test", status="completed", conclusion="success",
                                       queued_seconds=1, run_seconds=4, total_seconds=5,
                                       zero_step_cancelled=False,
                                       steps=[dict(name="build", conclusion="success", run_seconds=2)]))
        self.assertTrue(rows[-1]["zero_step_cancelled"])
        result = self.invoke([first], options=("--format", "text"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("peak_macos_concurrency = 1", result.stdout)
        self.assertIn("build", result.stdout)
        self.assertNotIn("macOS-15", result.stdout)

    def test_invalid_exports_never_emit_partial_results(self):
        missing = job(1, 5)
        del missing["created_at"]
        for data in [
            {}, {"jobs": {}}, [missing], [job(3, 2)], [dict(job(2, 4), created_at=stamp(3))],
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
