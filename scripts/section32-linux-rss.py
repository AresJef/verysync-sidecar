#!/usr/bin/env python3
"""Capture aggregate residency and the fixture's live Rust allocations."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import psutil

METRICS = {"Rss", "Pss", "Anonymous", "Pss_Anon", "Private_Clean", "Private_Dirty"}


def read_jsonl(path):
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True)
            if line.endswith(b"\n")]


def sample(roles):
    row = {"unix_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns(), "roles": {}}
    for name, role in roles.items():
        try:
            process = psutil.Process(role["pid"])
            if process.create_time() != role["creation_time"]:
                raise RuntimeError("process creation time differs")
            path = Path("/proc") / str(process.pid) / "smaps_rollup"
            metrics = {}
            for line in path.read_text().splitlines():
                field, _, measure = line.partition(":")
                if field in METRICS:
                    count, unit = measure.split()
                    if unit != "kB":
                        raise ValueError("unexpected kernel aggregate unit")
                    metrics[field + "_bytes"] = int(count) * 1024
            row["roles"][name] = {**role, **metrics, "thread_count": process.num_threads()}
        except (OSError, RuntimeError, psutil.Error) as error:
            row["roles"][name] = {**role, "unavailable": type(error).__name__}
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    source = Path(__file__).resolve().parent
    supervisor = subprocess.Popen(
        [sys.executable, "-B", str(source / "section32-linux-supervisor.py"), "--scope", "diagnostic",
         "--root", str(args.root), "--build-receipt", str(args.receipt)], env=dict(os.environ))
    roles_file = args.root / "processes.json"
    events_file = args.root / "instruments/events.jsonl"
    planned_end = time.monotonic() + 1800
    last_count = 0
    try:
        while supervisor.poll() is None and time.monotonic() < planned_end:
            if roles_file.is_file():
                roles = json.loads(roles_file.read_bytes())
                original = read_jsonl(args.root / "instruments/samples.jsonl")
                if original:
                    sampler = original[0]["processes"]["sampler"]
                    roles["sampler"] = {key: sampler[key] for key in ("pid", "creation_time")}
                events = read_jsonl(events_file)
                if len(events) > last_count:
                    for event in events[last_count:]:
                        subset = {k: v for k, v in event.items() if k in (
                            "event", "round", "elapsed_ms", "unix_ns",
                            "live_rust_requested_bytes", "live_rust_allocations",
                            "before_touch_and_after_release", "clean",
                        )}
                        print("SECTION32_LINUX_EVENT " + json.dumps(subset, sort_keys=True), flush=True)
                    last_count = len(events)
                print("SECTION32_LINUX_SAMPLE " + json.dumps(sample(roles), sort_keys=True), flush=True)
            try:
                supervisor.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
    finally:
        if supervisor.poll() is None:
            if args.root.is_dir():
                (args.root / "stop").touch()
            supervisor.wait(timeout=120)
    events = read_jsonl(events_file)
    for event in events[last_count:]:
        subset = {k: v for k, v in event.items() if k in (
            "event", "round", "elapsed_ms", "unix_ns", "live_rust_requested_bytes",
            "live_rust_allocations", "before_touch_and_after_release", "clean",
        )}
        print("SECTION32_LINUX_EVENT " + json.dumps(subset, sort_keys=True), flush=True)
    return supervisor.returncode


if __name__ == "__main__":
    raise SystemExit(main())
