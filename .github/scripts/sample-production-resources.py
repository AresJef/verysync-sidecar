#!/usr/bin/env python3
"""Observe only registered test processes and disjoint directories in a test root."""

import argparse
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
from statistics import median
import sys
import time

import psutil


class DiskScanChanged(OSError):
    """A file disappeared or changed length during an otherwise readable scan."""


CORE_RESOURCE_FILES = frozenset({
    "c/.verysync-sidecar-core.log", "c/history/recent.db-wal",
    "c/index-v2/main.db-wal",
    "secondary/.verysync-sidecar-core.log", "secondary/.verysync-sidecar-generation",
})
BACKUP_METADATA = re.compile(r"round-[0-9]{2}/(?:manifest\.json|\.verysync-sidecar-copy-owner)")


def resource_file(bucket, relative):
    if bucket == "coredata":
        return relative in CORE_RESOURCE_FILES
    return bucket == "backups" and BACKUP_METADATA.fullmatch(relative) is not None


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    FILE_STANDARD_INFO = 1
    FILE_ATTRIBUTE_TAG_INFO = 9
    FILE_ID_INFO = 18

    class FileStandardInfo(ctypes.Structure):
        _fields_ = [("allocation_size", ctypes.c_longlong),
                    ("end_of_file", ctypes.c_longlong),
                    ("links", wintypes.DWORD),
                    ("delete_pending", ctypes.c_byte),
                    ("directory", ctypes.c_byte)]

    class FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [("attributes", wintypes.DWORD), ("reparse_tag", wintypes.DWORD)]

    class FileIdInfo(ctypes.Structure):
        _fields_ = [("volume_serial", ctypes.c_ulonglong), ("file_id", ctypes.c_ubyte * 16)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                          wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    open_file.restype = wintypes.HANDLE
    read_info = kernel.GetFileInformationByHandleEx
    read_info.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
    read_info.restype = wintypes.BOOL
    close = kernel.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.BOOL


def file_measurement(path, metadata):
    if os.name != "nt":
        identity = (metadata.st_dev, metadata.st_ino) if metadata.st_ino else None
        return metadata.st_size, metadata.st_blocks * 512, identity

    # FILE_READ_ATTRIBUTES, share read/write/delete, OPEN_EXISTING,
    # FILE_FLAG_OPEN_REPARSE_POINT. Do not follow a replaced file as a link.
    handle = open_file(str(path), 0x80, 7, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        standard = FileStandardInfo()
        attributes = FileAttributeTagInfo()
        identity = FileIdInfo()
        records = ((FILE_STANDARD_INFO, standard), (FILE_ATTRIBUTE_TAG_INFO, attributes),
                   (FILE_ID_INFO, identity))
        for kind, record in records:
            if not read_info(handle, kind, ctypes.byref(record), ctypes.sizeof(record)):
                raise ctypes.WinError(ctypes.get_last_error())
        if (standard.directory or standard.delete_pending
                or attributes.attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise DiskScanChanged("file changed type or was removed during the allocation read")
        file_key = (identity.volume_serial, bytes(identity.file_id))
        # FILE_STANDARD_INFO reports EOF and allocated size for the same handle.
        if standard.end_of_file < 0 or standard.allocation_size < 0:
            raise OSError("Windows reported an invalid file size")
        return standard.end_of_file, standard.allocation_size, file_key
    finally:
        close(handle)


def disk_sample(directory, track_parts=False):
    retries = []
    retry_details = []
    for _ in range(3):
        result, stable = scan_disk_once(directory, track_parts)
        if stable:
            break
        if len(retries) < 2:
            retries.append(result["errors"])
            if track_parts:
                retry_details.append(result["error_files"])
    result["discarded_scans"] = retries
    if track_parts:
        result["discarded_error_files"] = retry_details
    return result


def scan_disk_once(directory, track_parts=False):
    files = logical = allocated = skipped = 0
    errors = {}
    changed = False
    unreadable = False
    inodes = set()
    details = {}
    error_files = {}
    bucket = directory.name
    pending = [(os.fspath(directory), ".")]
    while pending:
        path, relative = pending.pop()
        try:
            metadata = os.stat(path, follow_symlinks=False)
            is_reparse = getattr(metadata, "st_file_attributes", 0) & getattr(
                stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0
            )
            if stat.S_ISLNK(metadata.st_mode) or is_reparse:
                if track_parts and resource_file(bucket, relative):
                    raise OSError("tracked sample path became a symbolic link or reparse point")
                skipped += 1
                continue
            if stat.S_ISDIR(metadata.st_mode):
                with os.scandir(path) as entries:
                    prefix = "" if relative == "." else relative + "/"
                    pending.extend((entry.path, prefix + entry.name) for entry in entries)
            elif stat.S_ISREG(metadata.st_mode):
                length, blocks, identity = file_measurement(path, metadata)
                files += 1
                logical += length
                assigned = 0
                if identity is None or identity not in inodes:
                    assigned = blocks
                    allocated += assigned
                    if identity is not None:
                        inodes.add(identity)
                if track_parts and resource_file(bucket, relative):
                    details[relative] = [length, assigned]
            else:
                skipped += 1
        except OSError as error:
            code = error.errno if error.errno is not None else type(error).__name__
            errors[str(code)] = errors.get(str(code), 0) + 1
            if track_parts:
                error_files[relative] = str(code)
            if relative != "." and isinstance(error, (FileNotFoundError, DiskScanChanged)):
                changed = True
            else:
                unreadable = True
    result = {
        "files": files, "logical_bytes": logical,
        "allocated_bytes": allocated if not errors else None,
        "skipped_special": skipped, "errors": errors,
    }
    if track_parts:
        result.update(file_bytes=details, error_files=error_files)
    return result, not changed or unreadable


if sys.platform == "darwin":
    import ctypes

    RUSAGE_INFO_V4 = 4

    # sys/resource.h: UUID, seven counters, ri_phys_footprint, then 27 counters.
    class RusageInfoV4(ctypes.Structure):
        _fields_ = [("uuid", ctypes.c_uint8 * 16), ("prefix", ctypes.c_uint64 * 7),
                    ("ri_phys_footprint", ctypes.c_uint64), ("suffix", ctypes.c_uint64 * 27)]

    try:
        pid_rusage = ctypes.CDLL("/usr/lib/libSystem.B.dylib").proc_pid_rusage
        pid_rusage.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(RusageInfoV4)]
        pid_rusage.restype = ctypes.c_int
    except (AttributeError, OSError):
        pid_rusage = None

    def physical_footprint(pid):
        usage = RusageInfoV4()
        try:
            if pid_rusage is not None and pid_rusage(pid, RUSAGE_INFO_V4, ctypes.byref(usage)) == 0:
                return usage.ri_phys_footprint or None
        except OSError:
            pass
        return None


def process_sample(process, expected_creation_time):
    try:
        if not process.is_running() or process.create_time() != expected_creation_time:
            return {"pid": process.pid, "unavailable": "process identity ended or changed"}
        with process.oneshot():
            rss = process.memory_info().rss
            count = process.num_handles() if os.name == "nt" else process.num_fds()
        footprint = physical_footprint(process.pid) if sys.platform == "darwin" else None
        if not process.is_running() or process.create_time() != expected_creation_time:
            return {"pid": process.pid, "unavailable": "process identity ended or changed"}
    except psutil.Error as error:
        return {"pid": process.pid, "creation_time": expected_creation_time,
                "unavailable": type(error).__name__}
    result = {"pid": process.pid, "creation_time": expected_creation_time,
              "rss_bytes": rss, "handles" if os.name == "nt" else "fds": count}
    if footprint is not None:
        result["phys_footprint_bytes"] = footprint
    return result


def clock_discontinuities(previous, current, max_gap_ns, max_skew_ns):
    if previous is None:
        return []
    elapsed = current["monotonic_ns"] - previous["monotonic_ns"]
    wall = current["wall_ns"] - previous["wall_ns"]
    findings = []
    if elapsed <= 0 or elapsed > max_gap_ns:
        findings.append("heartbeat-gap")
    if abs(wall - elapsed) > max_skew_ns:
        findings.append("wall-monotonic-discontinuity")
    return findings


def assess_tail_windows(baseline, final, cooldown, resolution, absolute_limit):
    """Inputs consist of samples from separately verified comparable idle windows."""
    if any(value >= absolute_limit for values in baseline + final + [cooldown] for value in values):
        return {"classification": "hard-limit"}
    if len(baseline) < 3 or len(final) < 3 or not all(baseline + final):
        return {"classification": "insufficient-windows"}
    control = [median(values) for values in baseline]
    center = median(control)
    tolerance = max(max(control) - min(control),
                    3 * median([abs(value - center) for value in control]), resolution)
    tails = [median(values) for values in final[-3:]]
    high = all(value > center + tolerance for value in tails)
    climbs = all(left < right for left, right in zip(tails, tails[1:]))
    persists = bool(cooldown) and median(cooldown) > center + tolerance
    if high and (climbs or persists):
        classification = "persistent-growth"
    elif high:
        classification = "needs-cooldown" if not cooldown else "recovered"
    else:
        classification = "within-baseline"
    return {"classification": classification, "baseline": center,
            "tolerance": tolerance, "final_medians": tails}


def explicit_process(specification):
    try:
        role, pid, started = specification.split("=", 2)
        return role, psutil.Process(int(pid)), float(started)
    except (ValueError, psutil.Error) as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def sampler_allocator_cleanup():
    if sys.platform != "linux":
        return None
    import ctypes

    trim = getattr(ctypes.CDLL(None), "malloc_trim", None)
    if trim is not None:
        trim.argtypes = [ctypes.c_size_t]
        trim.restype = ctypes.c_int
    return trim


def run_sampler(options):
    if psutil.__version__ != "7.2.2":
        raise RuntimeError("psutil 7.2.2 is required")
    root = options.root.resolve(strict=True)
    if not options.bucket or len(set(options.bucket)) != len(options.bucket):
        raise ValueError("specify each evidence bucket once")
    if any(not re.fullmatch(r"[a-z][a-z0-9_-]*", name) for name in options.bucket):
        raise ValueError("each bucket must be one directory directly under the test root")
    roles = [(role, process.pid) for role, process, _ in options.process]
    if len(set(role for role, _ in roles)) != len(roles) or len(
        {pid for _, pid in roles}
    ) != len(roles) or any(role == "sampler" or pid == os.getpid() for role, pid in roles):
        raise ValueError("process roles and identities must be distinct")
    buckets = {name: root / name for name in options.bucket}
    sampler = psutil.Process()
    processes = options.process + [("sampler", sampler, sampler.create_time())]
    release_sampler_pages = sampler_allocator_cleanup()
    previous = None
    count = 0
    next_sample = time.monotonic()
    start_fs = shutil.disk_usage(root).free
    with options.output.open("x", encoding="utf-8") as output:
        while not options.stop or not options.stop.exists():
            released = bool(release_sampler_pages(0)) if release_sampler_pages is not None else None
            point = {"sequence": count, "wall_ns": time.time_ns(),
                     "monotonic_ns": time.monotonic_ns()}
            point["clock_findings"] = clock_discontinuities(
                previous, point, int(options.max_gap * 1e9), int(options.max_skew * 1e9)
            )
            point["processes"] = {role: process_sample(process, started)
                                  for role, process, started in processes}
            if released is not None:
                point["sampler_released_allocator_pages"] = released
            point["disk"] = {
                name: disk_sample(directory, name in options.track_parts) for name, directory in buckets.items()
            }
            if options.track_parts:
                point["sampler_allocated_blocks"] = sys.getallocatedblocks()
            point["volume_free_bytes"] = shutil.disk_usage(root).free
            if point["volume_free_bytes"] < options.reserve_bytes:
                point["stop_reason"] = "volume-free-space-floor"
            elif start_fs - point["volume_free_bytes"] > options.max_growth_bytes:
                point["stop_reason"] = "volume-space-growth"
            print(json.dumps(point, sort_keys=True), file=output, flush=True)
            os.fsync(output.fileno())
            count += 1
            if "stop_reason" in point:
                return 2
            if options.samples and count >= options.samples:
                return 0
            previous = {key: point[key] for key in ("wall_ns", "monotonic_ns")}
            del point
            next_sample += options.interval
            remaining = next_sample - time.monotonic()
            if remaining <= 0:
                next_sample = time.monotonic()
            else:
                time.sleep(remaining)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--bucket", action="append", default=[])
    parser.add_argument("--track-parts", action="append", default=[], choices=("coredata", "backups"))
    parser.add_argument("--process", type=explicit_process, action="append", default=[],
                        metavar="ROLE=PID=CREATION_TIME")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--stop", type=Path)
    parser.add_argument("--samples", type=int, default=0, help="0 runs until stopped")
    parser.add_argument("--interval", type=float, default=30)
    parser.add_argument("--max-gap", type=float, default=90)
    parser.add_argument("--max-skew", type=float, default=10)
    parser.add_argument("--reserve-bytes", type=int, default=20 * 1024**3)
    parser.add_argument("--max-growth-bytes", type=int, default=32 * 1024**3)
    options = parser.parse_args()
    if (not all(map(math.isfinite, (options.interval, options.max_gap, options.max_skew)))
            or options.interval <= 0 or options.max_gap < options.interval
            or options.max_skew <= 0 or min(options.reserve_bytes,
                                            options.max_growth_bytes, options.samples) < 0):
        parser.error("invalid sample, interval or disk bound")
    return run_sampler(options)


if __name__ == "__main__":
    raise SystemExit(main())
