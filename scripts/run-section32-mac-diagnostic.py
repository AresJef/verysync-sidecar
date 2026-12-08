#!/usr/bin/env python3
"""Compare observation cadences on two exact E17 calibration workloads."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

import psutil

EXPECTED = {
    "crate_sha256": "50c1df9c5de48a66ab08c8357dcbe3dcdf160b6d356bc963dbd4e152b7d8e63a",
    "sdk_binary_sha256": "689d849ec6cac601a3477b18b527f93ec2a96c3978a2e47c9bda3eeb30268022",
    "engine_sha256": "f8e9bd67be3fb1b45eafea794008c4dfae24aec4e177617578b268598bf12274",
}
GIB = 1024 ** 3
SCOPE_SECONDS = 115 * 60
stop_requested = False


class RoleExtras(ctypes.Structure):
    _fields_ = [("rss_bytes", ctypes.c_uint64), ("footprint_bytes", ctypes.c_uint64),
                ("start_abstime", ctypes.c_uint64), ("thread_count", ctypes.c_int32)]


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def write(path, document):
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")


def journal(path):
    if not path.is_file():
        return []
    lines = path.read_bytes().splitlines(keepends=True)
    return [json.loads(line) for line in lines if line.endswith(b"\n")]


def request_stop(*_):
    global stop_requested
    stop_requested = True


def capacity(root):
    free = shutil.disk_usage(root).free
    used = int(subprocess.check_output(
        ["/usr/bin/du", "-sk", str(root)], text=True, timeout=15).split()[0]) * 1024
    ac = "Now drawing from 'AC Power'" in subprocess.check_output(
        ["/usr/bin/pmset", "-g", "batt"], text=True, timeout=12)
    return {"free_bytes": free, "allocated_bytes": used, "ac": ac}


def no_live_roles(roles):
    for role in roles.values():
        try:
            if psutil.Process(role["pid"]).create_time() == role["creation_time"]:
                return False
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
    return True


def collect_roles(roles, capture, phase):
    row = {"monotonic_ns": time.monotonic_ns(), "unix_ns": time.time_ns(),
           "last_business_event": phase, "roles": {}}
    for name, role in roles.items():
        result = RoleExtras()
        try:
            process = psutil.Process(role["pid"])
            if process.create_time() != role["creation_time"]:
                raise RuntimeError("process creation time differs")
            code = capture(role["pid"], ctypes.byref(result))
            if code != 0:
                row["roles"][name] = {**role, "native_error_code": code,
                                      "rss_bytes": process.memory_info().rss,
                                      "thread_count": process.num_threads(), "footprint_bytes": None}
                continue
            if process.create_time() != role["creation_time"]:
                raise RuntimeError("process creation time changed during read")
            row["roles"][name] = {**role, **{key: getattr(result, key) for key, _ in result._fields_}}
        except (psutil.Error, RuntimeError) as error:
            row["roles"][name] = {**role, "unavailable": type(error).__name__}
    return row


def lane(args, name, interval, capture, env):
    lane_root = args.output / name
    lane_root.mkdir(mode=0o700)
    root = args.scratch / name
    started = time.monotonic()
    roles = {}
    stopped = None
    with (lane_root / "supervisor.log").open("xb") as log, (lane_root / "supplemental.jsonl").open("x") as points:
        script = args.checkout / "scripts/run-production-reliability.py"
        command = ["/usr/bin/caffeinate", "-i", "-s", sys.executable, "-B", str(script),
                   "--scope", "calibration", "--root", str(root), "--build-receipt", str(args.receipt)]
        child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        write(lane_root / "binding.json", {"lane": name, "sampling_interval_s": interval,
              "identities": EXPECTED, "started_unix_ns": time.time_ns(), "supervisor_pid": child.pid,
              "scope_seconds": SCOPE_SECONDS, "control": "supplemental observation cadence only"})
        next_check = started
        previous_phase = None
        event_offset = 0
        try:
            while child.poll() is None:
                now = time.monotonic()
                if now >= next_check:
                    state = capacity(args.scratch)
                    with (lane_root / "capacity.jsonl").open("a") as states:
                        states.write(json.dumps({"unix_ns": time.time_ns(), **state}) + "\n")
                    if not state["ac"] or state["free_bytes"] < 20 * GIB or state["allocated_bytes"] > 32 * GIB:
                        stopped = "capacity-or-ac"
                    next_check = now + 30
                if stop_requested or started + SCOPE_SECONDS + 145 < now:
                    stopped = stopped or ("scoped-signal" if stop_requested else "scope-deadline")
                if stopped:
                    break
                paths = root / "instruments"
                if "sampler" not in roles:
                    samples = journal(paths / "samples.jsonl")
                    known = root / "processes.json"
                    if known.is_file() and samples:
                        roles = json.loads(known.read_bytes())
                        sampler = samples[0]["processes"]["sampler"]
                        roles["sampler"] = {field: sampler[field] for field in ("pid", "creation_time")}
                        write(lane_root / "roles.json", roles)
                if roles:
                    events = paths / "events.jsonl"
                    with events.open("rb") as input_events:
                        input_events.seek(event_offset)
                        while line := input_events.readline():
                            if not line.endswith(b"\n"):
                                break
                            event = json.loads(line)
                            previous_phase = {key: event[key] for key in ("event", "round", "elapsed_ms") if key in event}
                            event_offset = input_events.tell()
                    points.write(json.dumps(collect_roles(roles, capture, previous_phase), sort_keys=True) + "\n")
                    points.flush()
                try:
                    child.wait(timeout=interval if roles else 1)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if child.poll() is None:
                if root.is_dir():
                    (root / "stop").touch()
                child.wait(timeout=130)
    for name in ("identity.json", "execution.json", "processes.json", "sdk.log", "sampler.log",
                 "cleanup.log", "instruments/samples.jsonl", "instruments/events.jsonl"):
        origin = root / name
        if origin.is_file() and not origin.is_symlink():
            target = lane_root / name
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(origin, target)
    verified = False
    if child.returncode == 0:
        checker = args.checkout / "scripts/check-production-continuity.py"
        checked = subprocess.run([sys.executable, "-B", str(checker), str(root),
                                  "--output", str(lane_root / "original-verdict.json")],
                                 capture_output=True, timeout=60)
        (lane_root / "checker.log").write_bytes(checked.stdout + checked.stderr)
        verified = checked.returncode == 0
    clean = bool(roles) and no_live_roles(roles)
    write(lane_root / "terminal.json", {"supervisor_exit": child.returncode, "stopped": stopped,
          "no_recorded_role_alive": clean, "calibration_verified": verified,
          "owned_tree_removed": clean and root.is_dir(), "duration_s": time.monotonic() - started})
    if clean and root.is_dir():
        shutil.rmtree(root)
    return clean and verified and not stopped


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("checkout", "scratch", "output", "receipt", "engine", "helper"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    if any(not getattr(args, name).is_absolute() for name in
           ("checkout", "scratch", "output", "receipt", "engine", "helper")):
        parser.error("provide absolute task-owned paths")
    if sys.platform != "darwin" or psutil.__version__ != "7.2.2":
        parser.error("native macOS and pinned psutil 7.2.2 are required")
    identity = json.loads(args.receipt.read_bytes())
    for role, path in {"crate": Path(identity["crate"]), "sdk_binary": Path(identity["sdk_binary"]),
                       "engine": args.engine}.items():
        if digest(path) != EXPECTED[role + "_sha256"]:
            parser.error(f"failed frozen {role} identity")
    args.output.mkdir(mode=0o700)
    lib = ctypes.CDLL(str(args.helper))
    capture = lib.capture_role_extras
    capture.argtypes = [ctypes.c_int, ctypes.POINTER(RoleExtras)]
    capture.restype = ctypes.c_int
    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    env = os.environ | {"VERYSYNC_TEST_BINARY": str(args.engine),
                        "VERYSYNC_TEST_BINARY_SHA256": EXPECTED["engine_sha256"],
                        "TMPDIR": str(args.scratch / "tmp"), "PYTHONDONTWRITEBYTECODE": "1"}
    (args.scratch / "tmp").mkdir(mode=0o700)
    for name, spacing in (("a-baseline-30s", 30), ("b-observation-1s", 1)):
        if not lane(args, name, spacing, capture, env):
            return 1
        if stop_requested:
            return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
