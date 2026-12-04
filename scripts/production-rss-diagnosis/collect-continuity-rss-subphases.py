"""Take bounded supplemental reads during one isolated continuity calibration."""

import argparse
import ctypes
import json
import os
from pathlib import Path
from runpy import run_path
import sys
from time import monotonic, monotonic_ns, sleep, time_ns

import psutil


PHASES = {"warmup", "warmup_effects", "warmup_backup", "active", "active_effects", "faults", "fault_effects",
          "idle", "backup", "round_complete", "cooldown", "exit"}
ROLES = ("sdk", "engine", "sampler")


def wait_for_receipts(root, deadline):
    identity_path = root / "identity.json"
    processes_path = root / "processes.json"
    samples_path = root / "instruments/samples.jsonl"
    while monotonic() < deadline:
        if identity_path.is_file() and processes_path.is_file() and samples_path.is_file():
            with samples_path.open("rb") as stream:
                sample = stream.readline()
            if sample.endswith(b"\n"):
                return (json.loads(identity_path.read_bytes()), json.loads(processes_path.read_bytes()),
                        json.loads(sample)["processes"])
        sleep(0.1)
    raise TimeoutError("the isolated calibration did not publish a complete first identity sample")


def bind_processes(receipt, sampled):
    if set(receipt) != {"sdk", "engine"} or set(sampled) != set(ROLES):
        raise ValueError("the owned receipt must identify SDK, engine and independent sampler")
    bound = {}
    for role in ROLES:
        observed = sampled[role]
        key = (observed["pid"], observed["creation_time"])
        if role in receipt and key != (receipt[role]["pid"], receipt[role]["creation_time"]):
            raise ValueError(f"{role}: first sample and owned receipt identify different processes")
        process = psutil.Process(key[0])
        if process.create_time() != key[1]:
            raise ValueError(f"{role}: creation time differs before the first supplemental read")
        bound[role] = (process, key[1])
    if len({process.pid for process, _ in bound.values()}) != 3:
        raise ValueError("resource measurements must bind three distinct processes")
    return bound


def darwin_rusage_reader():
    if sys.platform != "darwin":
        return None
    types = run_path(str(Path(__file__).with_name("calibrate-darwin-rusage.py")))
    rusage_type = types["RusageInfo"]
    function = ctypes.CDLL(None, use_errno=True).proc_pid_rusage
    function.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(rusage_type)]
    function.restype = ctypes.c_int

    def read(pid):
        result = rusage_type()
        if function(pid, 0, ctypes.byref(result)):
            return {"kernel_error": ctypes.get_errno()}
        return {"kernel_rss_bytes": result.resident_size,
                "physical_footprint_bytes": result.physical_footprint,
                "kernel_birth": result.started_at}
    return read


def resource_snapshot(owned, darwin, include_linux_detail):
    records = {}
    for role, (process, created) in owned.items():
        try:
            if not process.is_running() or process.create_time() != created:
                records[role] = {"unavailable": "owned-identity-ended"}
                continue
            record = {"rss_bytes": process.memory_info().rss}
            if darwin is not None:
                record.update(darwin(process.pid))
            elif include_linux_detail and sys.platform == "linux":
                try:
                    memory = process.memory_full_info()
                    record.update(uss_bytes=memory.uss, pss_bytes=memory.pss)
                except (psutil.Error, AttributeError, NotImplementedError) as error:
                    record["detail_unavailable"] = type(error).__name__
            if not process.is_running():
                record = {"unavailable": "owned-identity-ended-during-read"}
            records[role] = record
        except psutil.Error as error:
            records[role] = {"unavailable": type(error).__name__}
    return records


def read_phases(events):
    phases = []
    while True:
        position = events.tell()
        raw = events.readline()
        if not raw.endswith("\n"):
            events.seek(position)
            return phases
        event = json.loads(raw)
        if event["event"] in PHASES:
            phases.append({key: event.get(key) for key in ("event", "round", "unix_ns", "elapsed_ms")})


def staging_view(root):
    # Read directory membership of only the two synthetic partial-download cases.
    counts = {}
    for name in ("cancel", "abort"):
        folder = root / "staging" / name
        try:
            with os.scandir(folder) as entries:
                counts[name] = sum(entry.name.startswith(".verysync-download-") for entry in entries)
        except FileNotFoundError:
            counts[name] = 0
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--crate-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-seconds", type=int, default=3050)
    parser.add_argument("--ready-timeout", type=int, default=20)
    args = parser.parse_args()
    if not 1 <= args.max_seconds <= 3050 or not 1 <= args.ready_timeout <= 90:
        parser.error("supplemental collection is bounded by a single short calibration")
    identity, receipt, sampled = wait_for_receipts(args.root, monotonic() + args.ready_timeout)
    if (identity["scope"], identity["commit"], identity["crate_sha256"]) != (
            "calibration", args.commit, args.crate_sha256):
        raise ValueError("supplemental observations require the named isolated calibration and frozen crate")
    owned = bind_processes(receipt, sampled)
    darwin = darwin_rusage_reader()
    stop = args.root / "sampler-stop"
    finish = monotonic() + args.max_seconds
    phase = None
    previous_sample = 0.0
    with (args.root / "instruments/events.jsonl").open(encoding="utf-8") as events, args.output.open(
            "x", encoding="utf-8", buffering=1) as output:
        header = {"stage": "diagnostic-only", "identity": {
            role: {"pid": process.pid, "created": created} for role, (process, created) in owned.items()},
                  "commit": args.commit, "crate_sha256": args.crate_sha256}
        print(json.dumps(header, sort_keys=True), file=output)
        while monotonic() < finish and not stop.exists():
            transitions = read_phases(events)
            if transitions:
                phase = transitions[-1]
            phase_age = (time_ns() - (phase or {}).get("unix_ns", 0)) / 10**9
            fast = phase_age < 3 and (phase or {}).get("event") in {"active", "faults", "fault_effects", "idle"}
            now = monotonic()
            if transitions or now - previous_sample >= (0.08 if fast else 5):
                start = monotonic_ns()
                snapshot = resource_snapshot(owned, darwin, not fast or bool(transitions))
                timing = {"mono_started_ns": start, "mono_finished_ns": monotonic_ns(),
                          "wall_at_ns": time_ns(), "phase": phase, "transitions": transitions,
                          "processes": snapshot}
                if fast and (phase or {}).get("event") in {"faults", "fault_effects"}:
                    timing["staging_case_counts"] = staging_view(args.root)
                print(json.dumps(timing, sort_keys=True), file=output)
                previous_sample = now
            sleep(0.04 if fast else 0.1)
        print(json.dumps({"stage": "owned-stop" if stop.exists() else "bounded-deadline"}), file=output)


if __name__ == "__main__":
    main()
