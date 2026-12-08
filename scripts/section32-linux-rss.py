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
            missing = sorted(field for field in METRICS if field + "_bytes" not in metrics)
            row["roles"][name] = {**role, **metrics, "thread_count": process.num_threads(),
                                  "missing": missing}
        except (OSError, RuntimeError, ValueError, psutil.Error) as error:
            row["roles"][name] = {**role, "unavailable": type(error).__name__}
    row["read_elapsed_ns"] = time.monotonic_ns() - row["monotonic_ns"]
    return row


def append_record(timeline, label, payload):
    entry = (json.dumps({"kind": label, "payload": payload}, sort_keys=True) + "\n").encode()
    if timeline.tell() + len(entry) > 1024 * 1024:
        raise ValueError("the Linux timeline exceeds its upload limit")
    timeline.write(entry)
    timeline.flush()


ACTIVE_FIELDS = {"status_reads", "borrowed_reconnects", "subscription_closes"}
FILE_FIELDS = {"file", "bytes", "sha256", "data_requests"}
FAULT_FIELDS = {"fault", "native_status", "data_requests", "verified_prefix", "verified_prefix_sha256",
                "final_exists", "record_state", "suffix_status", "sha256", "bytes",
                "modifying_requests", "observed_reads", "response_complete", "current_effect_matches"}
BACKUP_FIELDS = {"normal_secondary_exit", "secondary_pid", "pin", "verified_files", "verified_bytes",
                 "backup_removals", "sentinel_equal", "retained_snapshots", "manifest_bytes", "copy_owner_bytes"}


def select(row, names):
    return {key: value for key, value in row.items() if key in names}


def active_effects(row):
    return {**select(row, ACTIVE_FIELDS), "files": [select(item, FILE_FIELDS) for item in row["files"]]}


def emit_events(timeline, events):
    for event in events:
        subset = {key: event[key] for key in (
            "event", "round", "elapsed_ms", "unix_ns", "monotonic_ns",
            "live_rust_requested_bytes", "live_rust_allocations",
            "before_touch_and_after_release", "clean", "files", "sizes", "sha256",
            "staging_empty", "primary_identity_unchanged", "history_wal_frame_bytes",
            "index_wal_frame_bytes", "rounds", "sdk_pid", "engine_pid", "engine_sha256",
            "sdk_image_sha256", "warmup_s", "active_s", "faults_s", "idle_s", "cooldown_s",
        ) if key in event}
        match event["event"]:
            case "active_effects":
                subset["result"] = active_effects(event["result"])
            case "fault_effects":
                subset["result"] = [select(row, FAULT_FIELDS) for row in event["result"]]
            case "backup" | "warmup_backup":
                subset["result"] = select(event["result"], BACKUP_FIELDS)
            case "warmup_effects":
                subset["normal"] = active_effects(event["normal"])
                subset["faults"] = [select(row, FAULT_FIELDS) for row in event["faults"]]
        append_record(timeline, "event", subset)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--timeline", required=True, type=Path)
    args = parser.parse_args()
    with args.timeline.open("xb") as timeline:
        return run(args, timeline)


def run(args, timeline):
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
                emit_events(timeline, events[last_count:])
                last_count = len(events)
                append_record(timeline, "sample", sample(roles))
            try:
                supervisor.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
    finally:
        if supervisor.poll() is None:
            if args.root.is_dir():
                (args.root / "stop").touch()
            supervisor.wait(timeout=120)
    emit_events(timeline, read_jsonl(events_file)[last_count:])
    append_record(timeline, "supervisor", {"exit": supervisor.returncode})
    return supervisor.returncode


if __name__ == "__main__":
    raise SystemExit(main())
