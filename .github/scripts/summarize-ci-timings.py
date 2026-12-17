#!/usr/bin/env python3
"""Summarize offline GitHub Actions jobs exports without copying runner metadata."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import sys


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|\+00:00)", value
    ):
        raise ValueError("expected a UTC timestamp")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def duration(start, end):
    if end < start:
        raise ValueError("timestamps out of order")
    return (end - start).total_seconds()


def timing(record):
    start = timestamp(record["started_at"])
    end = timestamp(record["completed_at"])
    name, conclusion = record["name"], record["conclusion"]
    if not isinstance(name, str) or not name or not isinstance(conclusion, str) or not conclusion:
        raise ValueError("expected name and conclusion")
    return start, end, {"name": name, "conclusion": conclusion, "run_seconds": duration(start, end)}


def summarize(jobs):
    rows = []
    events = []
    mac_count = cancelled = max_queue = reused_count = 0
    for job in jobs:
        start, end, row = timing(job)
        created = timestamp(job["created_at"])
        labels = job["labels"]
        steps = job["steps"]
        if (not isinstance(labels, list) or not all(isinstance(label, str) for label in labels)
                or not isinstance(steps, list) or not isinstance(job["status"], str) or not job["status"]):
            raise ValueError("invalid job metadata")
        # A failed-job rerun can refresh created_at while retaining an earlier run.
        reused = start < created
        reused_count += int(reused)
        queued = None if reused else duration(created, start)
        empty_cancel = row["conclusion"] == "cancelled" and not steps
        row.update(status=job["status"], reused_from_earlier_attempt=reused, queued_seconds=queued,
                   total_seconds=row["run_seconds"] if reused else duration(created, end),
                   zero_step_cancelled=empty_cancel, steps=[timing(step)[2] for step in steps])
        rows.append(row)
        if "macos-" in row["name"].lower() or any("macos" in label.lower() for label in labels):
            mac_count += 1
            cancelled += int(empty_cancel)
            if reused:
                continue
            max_queue = max(max_queue, queued)
            if not empty_cancel and start < end:
                events.extend([(start, 1), (end, -1)])

    active = peak = 0
    # At equal times, departures sort before arrivals.
    for _, delta in sorted(events):
        active += delta
        peak = max(peak, active)
    return dict(total_jobs=len(rows), jobs=rows, reused_job_count=reused_count, macos_job_count=mac_count,
                peak_macos_concurrency=peak, max_macos_queued_seconds=max_queue,
                macos_zero_step_cancelled_count=cancelled)


def read_jobs(paths):
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8"))
        jobs = data["jobs"] if isinstance(data, dict) else data
        if not isinstance(jobs, list):
            raise ValueError("expected a job list")
        yield from jobs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args()
    try:
        summary = summarize(read_jobs(args.paths))
    except (OSError, ValueError, KeyError, TypeError):
        print("Invalid jobs export. Check job fields and UTC timestamps.", file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(summary, indent=2))
    else:
        jobs = summary.pop("jobs")
        for field, value in summary.items():
            print(f"{field} = {value}")
        for job in jobs:
            steps = job.pop("steps")
            print("Job", " ".join(f"{key}={json.dumps(value)}" for key, value in job.items()))
            for step in steps:
                print("  Step", " ".join(f"{key}={json.dumps(value)}" for key, value in step.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
