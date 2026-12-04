"""Calibrate Darwin RSS and physical footprint reads against one owned child."""

import argparse
import ctypes
import json
from pathlib import Path
import platform
import selectors
from statistics import median
import subprocess
import sys
from time import monotonic_ns


class RusageInfo(ctypes.Structure):
    # Darwin sys/resource.h rusage_info_v0.
    _fields_ = [("uuid", ctypes.c_ubyte * 16),
                ("user_time", ctypes.c_uint64),
                ("system_time", ctypes.c_uint64),
                ("pkg_idle_wakeups", ctypes.c_uint64),
                ("interrupt_wakeups", ctypes.c_uint64),
                ("pageins", ctypes.c_uint64),
                ("wired_size", ctypes.c_uint64),
                ("resident_size", ctypes.c_uint64),
                ("physical_footprint", ctypes.c_uint64),
                ("started_at", ctypes.c_uint64),
                ("exited_at", ctypes.c_uint64)]


CHILD = """
import mmap
import sys
print("ready", flush=True)
assert sys.stdin.readline().strip() == "allocate"
sizes = int(sys.argv[1])
with mmap.mmap(-1, sizes, flags=mmap.MAP_PRIVATE | mmap.MAP_ANON,
               prot=mmap.PROT_READ | mmap.PROT_WRITE) as memory:
    for offset in range(0, len(memory), mmap.PAGESIZE):
        memory[offset] = 199
    print("touched", flush=True)
    assert sys.stdin.readline().strip() == "release"
print("released", flush=True)
assert sys.stdin.readline().strip() == "exit"
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "darwin":
        raise RuntimeError("Darwin proc_pid_rusage is available only on macOS")
    system = ctypes.CDLL(None, use_errno=True)
    pid_rusage = system.proc_pid_rusage
    pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(RusageInfo)]
    pid_rusage.restype = ctypes.c_int
    size = 16 * 1024**2
    child = subprocess.Popen([sys.executable, "-B", "-c", CHILD, str(size)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    identities = set()
    timings = []
    measurements = {}

    def measure(stage):
        records = []
        for _ in range(20):
            if child.poll() is not None:
                raise RuntimeError("the exact owned test child exited early")
            information = RusageInfo()
            before = monotonic_ns()
            if pid_rusage(child.pid, 0, ctypes.byref(information)) != 0:
                raise OSError(ctypes.get_errno(), f"proc_pid_rusage failed during {stage}")
            timings.append(monotonic_ns() - before)
            identities.add(information.started_at)
            records.append({"rss_bytes": information.resident_size,
                            "physical_footprint_bytes": information.physical_footprint})
        return records

    try:
        with selectors.DefaultSelector() as collection:
            collection.register(child.stdout, selectors.EVENT_READ)
            for prompt, expected in ((None, "ready"), ("allocate", "touched"),
                                     ("release", "released")):
                if prompt is not None:
                    child.stdin.write(prompt + "\n")
                    child.stdin.flush()
                if not collection.select(timeout=4):
                    raise TimeoutError(f"the owned child did not reach {expected}")
                assert child.stdout.readline().strip() == expected
                measurements[expected] = measure(expected)
        assert len(identities) == 1 and next(iter(identities)) != 0
        child.stdin.write("exit\n")
        child.stdin.flush()
        assert child.wait(timeout=4) == 0
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        child.stdin.close()
        child.stdout.close()

    medians = {stage: {metric: median(row[metric] for row in records)
                       for metric in ("rss_bytes", "physical_footprint_bytes")}
               for stage, records in measurements.items()}
    for metric in ("rss_bytes", "physical_footprint_bytes"):
        assert medians["touched"][metric] - medians["ready"][metric] >= size - 1024**2
        assert medians["touched"][metric] - medians["released"][metric] >= size - 1024**2
    result = {"architecture": platform.machine(), "macos": platform.mac_ver()[0],
              "known_touched_bytes": size, "samples": measurements, "medians": medians,
              "read_time_ns": {"median": median(timings), "maximum": max(timings)},
              "same_owned_process_identity": len(identities) == 1, "child_exit": child.returncode}
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    main()
