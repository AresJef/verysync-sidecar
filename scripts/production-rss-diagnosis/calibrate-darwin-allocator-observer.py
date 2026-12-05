"""Calibrate same-process Darwin heap readings with known live bytes and a small directory scan."""

import argparse
import ctypes
from importlib.util import module_from_spec, spec_from_file_location
import json
import mmap
from pathlib import Path
import platform
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import psutil


class MallocStatistics(ctypes.Structure):
    # macOS SDK malloc/malloc.h: malloc_statistics_t.
    _fields_ = [("blocks_in_use", ctypes.c_uint),
                ("size_in_use", ctypes.c_size_t),
                ("max_size_in_use", ctypes.c_size_t),
                ("size_allocated", ctypes.c_size_t)]


def load_sampler(checkout):
    spec = spec_from_file_location("sampling", checkout / "scripts/sample-production-resources.py")
    sampler = module_from_spec(spec)
    spec.loader.exec_module(sampler)
    return sampler


def setup_simulation(root):
    destination = root / "coredata"
    for family in ("index-v2", "history", "misc"):
        directory = destination / "c" / family
        directory.mkdir(parents=True)
        for number in range(24):
            (directory / f"synthetic-{number:03}.bin").write_bytes(bytes(64 + number))
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pressure-relief", action="store_true")
    args = parser.parse_args()
    if sys.platform != "darwin":
        raise RuntimeError("the Darwin allocator calibration requires macOS")
    commit = subprocess.check_output(["git", "-C", args.source, "rev-parse", "HEAD"],
                                     text=True).strip()
    allocator = ctypes.CDLL(None)
    statistics = allocator.malloc_zone_statistics
    statistics.argtypes = [ctypes.c_void_p, ctypes.POINTER(MallocStatistics)]
    statistics.restype = None
    allocator.malloc.argtypes = [ctypes.c_size_t]
    allocator.malloc.restype = ctypes.c_void_p
    allocator.free.argtypes = [ctypes.c_void_p]
    allocator.free.restype = None
    if args.pressure_relief:
        relief = allocator.malloc_zone_pressure_relief
        relief.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        relief.restype = ctypes.c_size_t
    sampler = load_sampler(args.source)
    process = psutil.Process()
    readings = []

    def observe(stage, relieve=False):
        intervention = {}
        if relieve:
            before_relief = time.monotonic_ns()
            released_bytes = relief(None, 0)
            intervention = {"allocator_reported_release_bytes": released_bytes,
                            "relief_elapsed_ns": time.monotonic_ns() - before_relief}
        info = MallocStatistics()
        statistics(None, ctypes.byref(info))
        readings.append({
            "stage": stage,
            "resident_bytes": process.memory_info().rss,
            "python_allocated_blocks": sys.getallocatedblocks(),
            **intervention,
            **{field: getattr(info, field) for field, _ in info._fields_},
        })
        return readings[-1]

    size = 16 * 1024**2
    page = mmap.PAGESIZE
    with TemporaryDirectory(prefix="isolated-rss-calibration-", dir=args.scratch) as private:
        synthetic = setup_simulation(Path(private))
        expected = sampler.disk_sample(synthetic, True)
        assert (expected["files"], expected["errors"]) == (72, {}), expected
        for _ in range(10):
            assert sampler.disk_sample(synthetic, True) == expected
        observe("before_directory_scans")
        start = time.monotonic()
        for _ in range(350):
            assert sampler.disk_sample(synthetic, True) == expected
        seconds = time.monotonic() - start
        before_heap = observe("after_directory_scans")
        if args.pressure_relief:
            before_heap = observe("relief_after_directory_scans", relieve=True)
        allocation = allocator.malloc(size)
        if not allocation:
            raise MemoryError("controlled allocation failed")
        try:
            ctypes.memset(allocation, 101, size)
            live_heap = observe("known_live_and_written_heap")
            if args.pressure_relief:
                live_heap = observe("relief_while_heap_is_live", relieve=True)
        finally:
            allocator.free(allocation)
        freed_heap = observe("released_heap")
        time.sleep(1.0)
        settled_heap = observe("released_heap_after_one_second")
        if args.pressure_relief:
            settled_heap = observe("relief_after_heap_release", relieve=True)
        with mmap.mmap(-1, size) as mapping:
            for offset in range(0, size, page):
                mapping[offset] = 17
            live_map = observe("known_written_anonymous_mapping")
        released_map = observe("released_mapping")
        directory = Path(private)
    assert not directory.exists(), "isolated fixture was not cleaned"
    noise_limit = 1024**2
    assert live_heap["size_in_use"] - before_heap["size_in_use"] >= size - noise_limit
    assert live_heap["resident_bytes"] - before_heap["resident_bytes"] >= size - noise_limit
    assert live_heap["size_in_use"] - freed_heap["size_in_use"] >= size - noise_limit
    assert live_map["resident_bytes"] - settled_heap["resident_bytes"] >= size - noise_limit
    assert abs(live_map["size_in_use"] - settled_heap["size_in_use"]) < noise_limit
    assert live_map["resident_bytes"] - released_map["resident_bytes"] >= size - noise_limit
    report = {"commit": commit, "architecture": platform.machine(), "macos": platform.mac_ver()[0],
              "psutil_version": psutil.__version__, "fixed_synthetic_files": 72, "equal_scans": 350,
              "scan_seconds": seconds, "positive_control_bytes": size,
              "page_bytes": page, "readings": readings, "private_fixture_removed": True}
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    main()
