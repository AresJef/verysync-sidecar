#!/usr/bin/env python3
"""Record supplemental file and memory facts only in an owned diagnostic run."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import stat
import time

import psutil


SAMPLER_PATH = Path(__file__).with_name("sample-production-resources.py")
SPEC = importlib.util.spec_from_file_location("production_sampler", SAMPLER_PATH)
SAMPLER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SAMPLER)
WALS = ("c/history/recent.db-wal", "c/index-v2/main.db-wal")
MEMORY_FIELDS = {"rss", "vms", "uss", "pss", "private", "pagefile", "shared"}


def file_identity(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns)


def sqlite_header(path, length):
    if length == 0:
        return {"state": "empty"}
    try:
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_size != length
                or getattr(before, "st_file_attributes", 0)
                & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            return {"state": "changed"}
        with path.open("rb") as database:
            opened = os.fstat(database.fileno())
            if file_identity(before) != file_identity(opened):
                return {"state": "changed"}
            header = database.read(32)
            after = os.fstat(database.fileno())
        if file_identity(opened) != file_identity(after) or file_identity(after) != file_identity(path.lstat()):
            return {"state": "changed"}
    except OSError as error:
        return {"state": "unavailable", "reason": error.errno or type(error).__name__}
    if len(header) != 32 or int.from_bytes(header[:4], "big") not in (0x377F0682, 0x377F0683):
        return {"state": "unrecognized"}
    version = int.from_bytes(header[4:8], "big")
    page_bytes = int.from_bytes(header[8:12], "big")
    frame_bytes = page_bytes + 24
    if (version != 3007000 or not 512 <= page_bytes <= 65536
            or page_bytes & (page_bytes - 1) or (length - 32) % frame_bytes):
        return {"state": "unrecognized"}
    return {"state": "measured", "page_bytes": page_bytes, "frame_bytes": frame_bytes,
            "frames": (length - 32) // frame_bytes, "size": length}


def private_memory(identity):
    pid, created = identity["pid"], identity["creation_time"]
    try:
        process = psutil.Process(pid)
        if process.create_time() != created or not process.is_running():
            return {"state": "different-process"}
        residency = process.memory_info()._asdict()
        try:
            residency.update(process.memory_full_info()._asdict())
            detail = {"state": "measured"}
        except (psutil.AccessDenied, NotImplementedError) as error:
            detail = {"state": "unavailable", "reason": type(error).__name__}
        if not process.is_running():
            return {"state": "ended"}
    except (psutil.Error, NotImplementedError) as error:
        return {"state": "unavailable", "reason": type(error).__name__}
    return {"state": "measured", "detail": detail,
            "bytes": {key: value for key, value in residency.items() if key in MEMORY_FIELDS}}


def original_processes(root):
    receipt = json.loads((root / "processes.json").read_bytes())
    samples = root / "instruments/samples.jsonl"
    until = time.monotonic() + 5
    while time.monotonic() < until:
        with samples.open("rb") as stream:
            first = stream.readline()
        if first.endswith(b"\n"):
            observed = json.loads(first)["processes"]
            if all(observed[name]["pid"] == identity["pid"]
                   and observed[name]["creation_time"] == identity["creation_time"]
                   for name, identity in receipt.items()):
                sampler = observed["sampler"]
                return receipt | {"sampler": {key: sampler[key]
                                             for key in ("pid", "creation_time")}}
            raise ValueError("the first observation does not identify the owned SDK and engine")
        time.sleep(.1)
    raise TimeoutError("the independent sampler did not finish its first record")


def snapshot(root, identities):
    start = time.time_ns()
    core = SAMPLER.disk_sample(root / "coredata", track_parts=True, inventory=True)
    backups = SAMPLER.disk_sample(root / "backups", track_parts=True, inventory=True)
    layouts = {}
    for relative in WALS:
        entry = core["inventory"].get(relative)
        layouts[relative] = sqlite_header(root / "coredata" / relative, entry[0]) if entry else {"state": "absent"}
    processes = {name: private_memory(identity) for name, identity in identities.items()}
    return {"wall_started_ns": start, "wall_finished_ns": time.time_ns(), "coredata": core,
            "backups": backups, "wal_headers": layouts, "memory": processes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    identity = json.loads((root / "identity.json").read_bytes())
    if identity["scope"] != "diagnostic":
        raise ValueError("explicit diagnostic scope is required for supplemental attribution")
    processes = original_processes(root)
    stop = root / "sampler-stop"
    # Keep the auxiliary scan out of the main sampler's 30-second observation slot.
    deadline = time.monotonic() + 10
    with (root / "instruments/attribution.jsonl").open("x", encoding="utf-8") as output:
        while not stop.exists():
            delay = deadline - time.monotonic()
            if delay > 0:
                time.sleep(min(delay, .5))
                continue
            sample = snapshot(root, processes)
            print(json.dumps(sample, sort_keys=True), file=output, flush=True)
            os.fsync(output.fileno())
            deadline += 30


if __name__ == "__main__":
    main()
