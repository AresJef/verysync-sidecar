#!/usr/bin/env python3
"""Run the three owned Windows ARM64 download witnesses in order."""
import argparse
from contextlib import ExitStack
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import platform
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("owned_live", HERE / "section32-windows-witness-live.py")
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)

TEST_MODULE = "download_receipt_controls::"
STAGES = {
    "ordinary": (TEST_MODULE + "download_receipt_witness_ordinary_baseline",
                 "windows-witness-ordinary", True, None),
    "held": (TEST_MODULE + "download_receipt_windows_real_handle_refusal_before_body",
             "native-windows-os32-before-body", False, "windows-held-terminal.json"),
    "recover": (TEST_MODULE + "download_receipt_windows_same_call_recovery_after_rollback",
                "native-windows-same-call-recovery", True, "windows-recovery-witness.json"),
}
ARM64 = 0xAA64
# The isolated recovery executable claims its first SDK diagnostics capture once.
RECOVERY_OPERATION_ID = 1
BUILD_TIMEOUT_SECONDS = 35 * 60
BUILD_CLEANUP_TIMEOUT_SECONDS = 5
MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
CAL_MARK = "SECTION32_CDB_CALIBRATION_BOUNDARY"
BEFORE_ROLLBACK = "SECTION32_CDB_BEFORE_ROLLBACK"
AFTER_ROLLBACK = "SECTION32_CDB_AFTER_ROLLBACK"
RETRY_DECISION = "SECTION32_CDB_RETRY_DECISION"
OUT_OF_RANGE_FAILURE_EXIT = 86
MAX_LOG_BYTES = 256 * 1024
FRAME_LIMIT = 2048
SENTINEL = b"ordinary synthetic file"
DATA_SHA256 = hashlib.sha256(b"abc").hexdigest()
IPC_FIELDS = {"nonce", "pid", "birth_filetime", "operation_id", "handle_label", "attempt",
              "staging_id", "cause", "os_code", "rollback_complete", "will_retry",
              "sequence", "remaining_millis", "sdk_body_attempts", "service_body_arrivals"}


class Unavailable(RuntimeError):
    """A stable reason code safe for publication."""


class StageRejected(Unavailable):
    def __init__(self, stage, observation):
        super().__init__(f"{stage}_{observation['reason']}")
        self.raw_failure_exit = strict_exit_code(observation["consumer_exit"]) or None


def strict_exit_code(value):
    # Booleans compare equal to process statuses but carry no exit evidence.
    return value if type(value) is int else None


def shell_failure_exit(raw_code):
    if not strict_exit_code(raw_code):
        return 2, False
    if 1 <= raw_code <= 255:
        return raw_code, False
    return OUT_OF_RANGE_FAILURE_EXIT, True


def need(condition, reason):
    if not condition:
        raise Unavailable(reason)


def hashed(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


# Retained for the frozen synthetic parser self-test. The hosted route uses
# only the PE machine field and launches no debugger or symbol reader.
def pe_metadata(path, codeview):
    with path.open("rb") as stream:
        size = path.stat().st_size

        def at(offset, count):
            need(0 <= offset <= size - count, "invalid_pe_bounds")
            stream.seek(offset)
            return stream.read(count)

        dos = at(0, 64)
        need(dos[:2] == b"MZ", "not_pe")
        offset, = struct.unpack_from("<I", dos, 60)
        header = at(offset, 24)
        need(header[:4] == b"PE\x00\x00", "not_pe")
        machine, nsections, _, _, _, optsize, _ = struct.unpack_from("<HHIIIHH", header, 4)
        if not codeview:
            return machine
        need(0 < nsections <= 96 and 168 <= optsize <= 4096, "invalid_pe_sections")
        opt = at(offset + 24, optsize)
        need(struct.unpack_from("<H", opt)[0] == 0x20B
             and struct.unpack_from("<I", opt, 108)[0] >= 7, "codeview_missing")
        debug_rva, debug_size = struct.unpack_from("<II", opt, 112 + 6 * 8)
        need(debug_rva > 0 and 28 <= debug_size <= 28 * 32 and debug_size % 28 == 0,
             "codeview_missing")
        for index in range(nsections):
            section = at(offset + 24 + optsize + 40 * index, 40)
            address, raw_size, base = struct.unpack_from("<III", section, 12)
            delta = debug_rva - address
            if not 0 <= delta <= raw_size - debug_size:
                continue
            records = at(base + delta, debug_size)
            for record in range(0, len(records), 28):
                kind, length, _, pointer = struct.unpack_from("<IIII", records, record + 12)
                if kind != 2 or not 25 <= length <= 4096:
                    continue
                data = at(pointer, length)
                if data[:4] == b"RSDS":
                    guid = UUID(bytes_le=data[4:20])
                    age, = struct.unpack_from("<I", data, 20)
                    name = PureWindowsPath(data[24:].split(b"\0", 1)[0].decode()).name
                    need(name.casefold().endswith(".pdb"), "invalid_codeview_name")
                    return machine, guid, age, name
        raise Unavailable("codeview_missing")


def pdb_metadata(path):
    with path.open("rb") as stream:
        header = stream.read(56)
        need(header[:32] == MSF7_MAGIC and len(header) == 56, "pdb_msf7_required")
        blocksize, _, blocks, directory_bytes, _, block_map = struct.unpack_from("<6I", header, 32)
        need(blocksize in (512, 1024, 2048, 4096, 8192) and 0 < blocks * blocksize <= path.stat().st_size
             and 12 <= directory_bytes <= blocksize * (blocksize // 4), "invalid_pdb_bounds")

        def block(index):
            need(0 < index < blocks, "invalid_pdb_block")
            stream.seek(index * blocksize)
            return stream.read(blocksize)

        directory_count = (directory_bytes + blocksize - 1) // blocksize
        refs = struct.unpack_from(f"<{directory_count}I", block(block_map))
        directory = b"".join(block(index) for index in refs)[:directory_bytes]
        count, = struct.unpack_from("<I", directory)
        need(2 <= count <= 16384 and 4 + 4 * count <= len(directory), "invalid_pdb_directory")
        sizes = struct.unpack_from(f"<{count}I", directory, 4)
        header_position = 4 + 4 * count + (0 if sizes[0] == 0xFFFFFFFF else
                                          4 * ((sizes[0] + blocksize - 1) // blocksize))
        need(28 <= sizes[1] < 0xFFFFFFFF and header_position <= len(directory) - 4, "pdb_info_missing")
        index, = struct.unpack_from("<I", directory, header_position)
        info = block(index)
        age, = struct.unpack_from("<I", info, 8)
        return UUID(bytes_le=info[12:28]), age


def matching_symbols(executable):
    machine, guid, age, name = pe_metadata(executable, True)
    need(machine == ARM64, "consumer_is_not_arm64")
    pdb = executable.with_name(name)
    need(pdb.is_file(), "matching_pdb_not_present_in_original_release_build")
    need(pdb_metadata(pdb) == (guid, age), "pdb_guid_or_age_mismatch")
    return pdb, {"exe_sha256": hashed(executable), "pdb_sha256": hashed(pdb),
                 "pdb_guid": str(guid), "pdb_age": age, "consumer_machine": "arm64"}


def calibration_values(output):
    values = []
    for chunk in re.split(rf"(?m)^\s*{CAL_MARK}\s*$", output)[1:]:
        sample = re.search(r"(?m)\bsample_id\s*=\s*(?:0n)?([12])\s*$", chunk)
        code = re.search(r"(?m)\bos_code\s*=\s*(?:0n)?([0-9]+)\s*$", chunk)
        rollback = re.search(r"(?mi)\brollback_complete\s*=\s*(true|false|[01])\s*$", chunk)
        if not all((sample, code, rollback)):
            raise Unavailable("calibration_locals_unreadable")
        values.append({"sample_id": int(sample[1]), "os_code": int(code[1]),
                       "rollback_complete": rollback[1].lower() in ("true", "1")})
    need(values == [{"sample_id": 1, "os_code": 32, "rollback_complete": True},
                    {"sample_id": 2, "os_code": 2, "rollback_complete": False}],
         "calibration_values_not_confirmed")
    return values


def run_logged(args, log, env, timeout):
    with log.open("xb") as output:
        child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, env=env)
        deadline = time.monotonic() + timeout
        flags = []
        scan_at = 0
        pending = b""
        with log.open("rb") as feed:
            while True:
                finished = child.poll() is not None
                feed.seek(scan_at)
                batch = feed.read(MAX_LOG_BYTES - scan_at + 1)
                if batch:
                    scan_at += len(batch)
                    for line in (pending + batch).splitlines(keepends=True):
                        if line.endswith(b"\n"):
                            pending = b""
                            marker = line.decode(errors="replace").strip()
                            if marker in (CAL_MARK, BEFORE_ROLLBACK, AFTER_ROLLBACK, RETRY_DECISION):
                                flags.append({"marker": marker, "observed_monotonic_ns": time.monotonic_ns()})
                        else:
                            pending = line
                if finished:
                    break
                if scan_at > MAX_LOG_BYTES or time.monotonic() >= deadline:
                    live.wait_owned(child, timeout=0)
                    raise Unavailable("owned_observer_log_limit_or_timeout")
                child_wait = min(0.01, max(0, deadline - time.monotonic()))
                try:
                    child.wait(timeout=child_wait)
                except subprocess.TimeoutExpired:
                    pass
        need(scan_at <= MAX_LOG_BYTES, "owned_observer_log_limit_or_timeout")
    return {"tool_exit": child.returncode, "observed_breakpoints": flags}


# Use fixed-width Win32 scalars even when checking the layout on a POSIX host.
DWORD = ctypes.c_uint32


class JobBasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", DWORD),
        ("Affinity", ctypes.c_size_t), ("PriorityClass", DWORD), ("SchedulingClass", DWORD),
    ]


class JobIoCounters(ctypes.Structure):
    _fields_ = [(field, ctypes.c_uint64) for field in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class JobExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JobBasicLimits), ("IoInfo", JobIoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class JobBasicAccounting(ctypes.Structure):
    _fields_ = [(field, ctypes.c_int64) for field in (
        "TotalUserTime", "TotalKernelTime", "ThisPeriodTotalUserTime", "ThisPeriodTotalKernelTime",
    )] + [(field, DWORD) for field in ("TotalPageFaultCount", "TotalProcesses",
                                      "ActiveProcesses", "TotalTerminatedProcesses")]


class BuildTreeCleanupUnconfirmed(Unavailable):
    def __init__(self):
        super().__init__("build_tree_cleanup_unconfirmed")


class BuildTreeState:
    def __init__(self):
        self.confirmed = True  # No build has started.


def require_build_cleanup(condition):
    if not condition:
        raise BuildTreeCleanupUnconfirmed()


class WindowsBuildJob:
    BASIC_ACCOUNTING = 1
    EXTENDED_LIMITS = 9
    KILL_ON_JOB_CLOSE = 0x2000

    def __init__(self, kernel=None):
        require_build_cleanup(
            ctypes.sizeof(ctypes.c_void_p) == 8
            and ctypes.sizeof(JobExtendedLimits) == 144
            and ctypes.sizeof(JobBasicAccounting) == 48
            and JobExtendedLimits.IoInfo.offset == 64
            and JobBasicAccounting.ActiveProcesses.offset == 40
        )
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True) if kernel is None else kernel
        handle = ctypes.c_void_p
        info_args = (handle, ctypes.c_int32, ctypes.c_void_p, DWORD)
        for name, result, arguments in (
            ("CreateJobObjectW", handle, (ctypes.c_void_p, ctypes.c_wchar_p)),
            ("SetInformationJobObject", ctypes.c_int32, info_args),
            ("AssignProcessToJobObject", ctypes.c_int32, (handle, handle)),
            ("TerminateJobObject", ctypes.c_int32, (handle, DWORD)),
            ("QueryInformationJobObject", ctypes.c_int32, (*info_args, ctypes.POINTER(DWORD))),
            ("CloseHandle", ctypes.c_int32, (handle,)),
        ):
            function = getattr(self.kernel, name)
            function.restype = result
            function.argtypes = arguments

        self.handle = self.kernel.CreateJobObjectW(None, None)
        require_build_cleanup(self.handle)
        try:
            limits = JobExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = self.KILL_ON_JOB_CLOSE
            require_build_cleanup(self.kernel.SetInformationJobObject(
                self.handle, self.EXTENDED_LIMITS, ctypes.byref(limits), ctypes.sizeof(limits)))
        except BaseException:
            self.close()
            raise

    def assign(self, child):
        require_build_cleanup(self.kernel.AssignProcessToJobObject(self.handle, int(child._handle)))

    def terminate_and_confirm(self):
        require_build_cleanup(self.kernel.TerminateJobObject(self.handle, 1))
        deadline = time.monotonic() + BUILD_CLEANUP_TIMEOUT_SECONDS
        accounting = JobBasicAccounting()
        while True:
            require_build_cleanup(self.kernel.QueryInformationJobObject(
                self.handle, self.BASIC_ACCOUNTING, ctypes.byref(accounting), ctypes.sizeof(accounting), None))
            if accounting.ActiveProcesses == 0:
                return
            require_build_cleanup(time.monotonic() < deadline)
            time.sleep(0.02)

    def close(self):
        require_build_cleanup(self.kernel.CloseHandle(self.handle))


def run_windows_build(argv, source, log, build_tree, *, job_factory=None):
    build_tree.confirmed = False
    job = (job_factory or WindowsBuildJob)()
    child = None
    assigned = False
    interrupted = False
    try:
        # Isolated Python blocks on the pipe before Cargo can create any descendants.
        # Forward the signed spelling of the full 32-bit Windows exit code.
        trampoline = ("import json,subprocess,sys; "
                      "code=subprocess.call(json.loads(sys.stdin.readline()),stdin=subprocess.DEVNULL); "
                      "raise SystemExit(code if code < 2**31 else code - 2**32)")
        child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", trampoline],
                                 cwd=source, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
        job.assign(child)
        assigned = True
        with child.stdin:
            live.pipewrite(child.stdin, argv)
        return child.wait(timeout=BUILD_TIMEOUT_SECONDS)
    except BaseException as error:
        interrupted = not isinstance(error, Exception)
        raise
    finally:
        try:
            try:
                try:
                    job.terminate_and_confirm()
                finally:
                    job.close()
            except Exception as error:
                raise BuildTreeCleanupUnconfirmed() from error
        finally:
            if child is not None:
                # Without assignment, the pipe has received no command and only the trampoline exists.
                try:
                    try:
                        if not assigned and child.poll() is None:
                            child.kill()
                        child.wait(timeout=BUILD_CLEANUP_TIMEOUT_SECONDS)
                    finally:
                        try:
                            child.stdin.close()
                        finally:
                            child._handle.Close()
                except Exception as error:
                    raise BuildTreeCleanupUnconfirmed() from error
        if assigned and not interrupted:
            build_tree.confirmed = True


def stop_build_tree(child):
    try:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=BUILD_CLEANUP_TIMEOUT_SECONDS)
        deadline = time.monotonic() + BUILD_CLEANUP_TIMEOUT_SECONDS
        while True:
            try:
                os.killpg(child.pid, 0)
            except ProcessLookupError:
                return
            # An orphan may already be dead and awaiting reaping by the system.
            groups = subprocess.check_output(["/bin/ps", "-Ao", "pgid=,stat="], text=True, timeout=2)
            if not any(group == str(child.pid) and not state.startswith("Z")
                       for group, state in (row.split() for row in groups.splitlines() if row.strip())):
                return
            require_build_cleanup(time.monotonic() < deadline)
            time.sleep(0.02)
    except (OSError, subprocess.SubprocessError) as error:
        raise BuildTreeCleanupUnconfirmed() from error


def run_posix_build(argv, source, log, build_tree):
    build_tree.confirmed = False
    child = subprocess.Popen(argv, cwd=source, stdin=subprocess.DEVNULL, stdout=log,
                             stderr=subprocess.STDOUT, start_new_session=True)
    interrupted = False
    try:
        return child.wait(timeout=BUILD_TIMEOUT_SECONDS)
    except BaseException as error:
        interrupted = not isinstance(error, Exception)
        raise
    finally:
        stop_build_tree(child)
        if not interrupted:
            build_tree.confirmed = True


def compile_own(crate, private, toolchain, build_tree):
    spec = importlib.util.spec_from_file_location("preparation", HERE / "prepare-production-run.py")
    prep = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prep)
    source = prep.unpack(crate, private / "unpacked")
    build = private / "build"
    argv = ["cargo", f"+{toolchain}", "test", "--release", "--locked", "--offline",
            "--features", "engine-tests,download", "--test", "transport_contract", "--no-run",
            "--message-format=json", "--target-dir", str(build)]
    with (private / "build.log").open("xb") as log:
        run_build = run_windows_build if os.name == "nt" else run_posix_build
        code = run_build(argv, source, log, build_tree)
    if code:
        raise StageRejected("build", {"consumer_exit": code, "reason": "cargo_nonzero"})
    executables = set()
    with (private / "build.log").open(errors="replace") as log:
        for line in log:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if (item.get("reason") == "compiler-artifact" and item.get("executable")
                    and item.get("target", {}).get("name") == "transport_contract"):
                executables.add(Path(item["executable"]).resolve(strict=True))
    need(len(executables) == 1, "exactly_one_own_consumer_required")
    executable = executables.pop()
    need(executable.is_relative_to(build.resolve()), "unknown_consumer_origin")
    return executable


def test_outcome(log, code, name):
    with log.open("rb") as stream:
        output = stream.read(MAX_LOG_BYTES + 1)
    lines = output.decode(errors="replace").splitlines()
    test_lines = [line.rstrip() for line in lines if re.fullmatch(r"test \S+ \.\.\. ok\s*", line)]
    totals = [line for line in lines if line.startswith("test result:")]
    passed = (len(output) <= MAX_LOG_BYTES and test_lines == [f"test {name} ... ok"]
              and len(totals) == 1 and totals[0].startswith("test result: ok. 1 passed; 0 failed;"))
    code = strict_exit_code(code)
    reason = None
    if code is None:
        reason = "consumer_exit_unconfirmed"
    elif code != 0:
        reason = "consumer_exit_nonzero"
    elif not passed:
        reason = "expected_test_pass_missing"
    return {"test": name, "expected_test_passed": passed, "consumer_exit": code,
            "admitted": reason is None, "reason": reason}


def positive(value):
    return type(value) is int and value > 0


def consumer_birth_filetime(consumer):
    import ctypes
    from ctypes import wintypes

    get_times = ctypes.WinDLL("kernel32", use_last_error=True).GetProcessTimes
    get_times.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
    get_times.restype = wintypes.BOOL
    created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
    need(get_times(int(consumer._handle), ctypes.byref(created), ctypes.byref(exited),
                   ctypes.byref(kernel), ctypes.byref(user)), "consumer_birth_unconfirmed")
    return (created.dwHighDateTime << 32) | created.dwLowDateTime


def require_unique_fields(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate frame field")
    return row


class Holder:
    def __init__(self, child, secret, report):
        self.child = child
        self.secret = secret
        self.report = report
        self.reader = None
        self.closed = False

    def start(self):
        self.reader = live.Stream(self.child.stdout)
        status, hello = self.reader.next(4)
        need(status == "event" and isinstance(hello, dict)
             and hello.get("owner_pid") == self.child.pid and hello.get("handle") == self.secret
             and hello.get("status") == "holding" and hello.get("source") == "win32_directory"
             and positive(hello.get("owner_birth_filetime")), "owned_win32_holder_did_not_open")
        self.report.update(holder_pid=self.child.pid, holder_birth_filetime=hello["owner_birth_filetime"])

    def command(self, command, timeout=2, **fields):
        live.pipewrite(self.child.stdin, {"command": command, "handle": self.secret, **fields})
        status, response = self.reader.next(timeout)
        need(status == "event" and isinstance(response, dict)
             and response.get("handle") == self.secret, "holder_reply_unconfirmed")
        return response

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.report["cleanup_release_confirmed"] = False
        try:
            if self.child.poll() is None and self.reader is not None:
                self.report["cleanup_release_confirmed"] = self.command("cleanup").get("cleanup_released") is True
        except Exception as issue:
            self.report["cleanup_issue"] = type(issue).__name__
        finally:
            try:
                self.child.stdin.close()
            except OSError as issue:
                self.report["cleanup_issue"] = type(issue).__name__
            finally:
                try:
                    self.report["holder_exit"] = live.wait_owned(self.child)
                finally:
                    if self.reader is not None:
                        self.reader.close()
                        self.reader.thread.join(timeout=2)
                        need(not self.reader.thread.is_alive(), "holder_reader_still_running")
                    else:
                        self.child.stdout.close()


class RecoveryGate:
    def __init__(self, nonce, label, deadline_ns, journal, holder, report,
                 expected_birth_filetime, expected_operation_id):
        need(positive(expected_birth_filetime) and positive(expected_operation_id),
             "consumer_recovery_identity_unconfirmed")
        self.nonce = nonce
        self.label = label
        self.deadline_ns = deadline_ns
        self.journal = journal
        self.holder = holder
        self.report = report
        self.expected_birth_filetime = expected_birth_filetime
        self.expected_operation_id = expected_operation_id
        self.claimed = False

    def accept(self, frame, consumer):
        refused = {"recovery_released": False}
        if (self.claimed or time.monotonic_ns() >= self.deadline_ns
                or not isinstance(frame, dict) or set(frame) != IPC_FIELDS
                or frame["nonce"] != self.nonce or frame["handle_label"] != self.label
                or type(frame["pid"]) is not int or frame["pid"] != consumer.pid
                or not all(positive(frame[key]) for key in ("birth_filetime", "operation_id",
                                                           "sequence", "remaining_millis"))
                or frame["birth_filetime"] != self.expected_birth_filetime
                or frame["operation_id"] != self.expected_operation_id
                or frame["remaining_millis"] > 8000
                or not isinstance(frame["staging_id"], str)
                or re.fullmatch(r"[a-f0-9]{32}", frame["staging_id"]) is None
                or frame["cause"] != "local_io"
                or frame["rollback_complete"] is not True or frame["will_retry"] is not True
                or any(type(frame[key]) is not int or frame[key] != expected
                       for key, expected in (("attempt", 1), ("os_code", 32),
                                             ("sdk_body_attempts", 0), ("service_body_arrivals", 0)))
                or consumer.poll() is not None):
            return refused
        self.claimed = True
        deadline_ns = min(self.deadline_ns, time.monotonic_ns() + frame["remaining_millis"] * 1_000_000)
        proof = {key: value for key, value in frame.items() if key != "nonce"}
        try:
            self.journal.write(json.dumps({**proof, "deadline_ns": deadline_ns}, sort_keys=True) + "\n")
            self.journal.flush()
            os.fsync(self.journal.fileno())
        except OSError as issue:
            self.report["recovery_journal_issue"] = type(issue).__name__
            return refused
        if time.monotonic_ns() >= deadline_ns or consumer.poll() is not None:
            return refused

        self.report["recovery_signals"] = 1
        try:
            response = self.holder.command(
                "recover", timeout=min(2, max(0, (deadline_ns - time.monotonic_ns()) / 1e9)),
                deadline_ns=deadline_ns,
            )
        except Unavailable:
            return refused
        closed = response.get("closed_ns")
        observed = response.get("observed_before_close_ns")
        if (response.get("recovery_released") is not True
                or not positive(observed) or not positive(closed) or not observed <= closed < deadline_ns):
            return refused
        self.report["release_order"] = {"observed_before_close_ns": observed, "closed_ns": closed,
                                        "deadline_ns": deadline_ns}
        self.report["recovery_prefix"] = proof
        return {"recovery_released": True, "closed_ns": closed, "deadline_ns": deadline_ns}


def service_recovery(listener, gate, consumer):
    # Allow a bounded interval to return a refusal to an expired client.
    stop_ns = gate.deadline_ns + 250_000_000
    while consumer.poll() is None and time.monotonic_ns() < stop_ns:
        try:
            connection, _ = listener.accept()
        except socket.timeout:
            continue
        with connection:
            # Bound the whole frame, including a client sending one byte at a time.
            deadline_ns = min(stop_ns, time.monotonic_ns() + 200_000_000)
            frame = b""
            try:
                while b"\n" not in frame and len(frame) <= FRAME_LIMIT:
                    remaining = (deadline_ns - time.monotonic_ns()) / 1e9
                    if remaining <= 0:
                        break
                    connection.settimeout(remaining)
                    data = connection.recv(FRAME_LIMIT + 1 - len(frame))
                    if not data:
                        break
                    frame += data
                try:
                    request = (json.loads(frame, object_pairs_hook=require_unique_fields)
                               if len(frame) <= FRAME_LIMIT and frame.endswith(b"\n") else None)
                except (ValueError, RecursionError):
                    request = None
                response = gate.accept(request, consumer)
                connection.settimeout(0.1)
                connection.sendall((json.dumps(response, sort_keys=True) + "\n").encode())
            except (ConnectionError, socket.timeout):
                continue


def launch_test(executable, name, ignored, env, log, report, coordinate=None, *, observe_birth=False):
    argv = [str(executable), name, "--exact", "--show-output", "--test-threads=1"]
    if ignored:
        argv.append("--ignored")
    with log.open("xb") as output:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output,
                                 stderr=subprocess.STDOUT, env=env)
        report["consumer_pid"] = child.pid
        try:
            if observe_birth:
                birth = consumer_birth_filetime(child)
                need(positive(birth), "consumer_birth_unconfirmed")
                report["consumer_birth_filetime"] = birth
            if coordinate is not None:
                coordinate(child, report["consumer_birth_filetime"])
            return child.wait(timeout=20)
        finally:
            if child.poll() is None:
                live.wait_owned(child, timeout=0)
            report["consumer_reaped"] = child.poll() is not None


def require_receipts(stage, evidence, report):
    _, label, _, extra = STAGES[stage]
    for name in (f"download-{label}.jsonl", f"wire-{label}.json"):
        path = evidence / name
        need(path.is_file() and 0 < path.stat().st_size <= MAX_LOG_BYTES, f"{stage}_receipt_missing")
    if extra is None:
        return
    detail = evidence / extra
    need(detail.is_file() and 0 < detail.stat().st_size <= MAX_LOG_BYTES, f"{stage}_receipt_missing")
    row = json.loads(detail.read_bytes())
    need(row.get("fixture_pid") == report["consumer_pid"]
         and row.get("holder_handle_label") == report["holder_handle_label"]
         and row.get("fixture_birth_filetime") == report["consumer_birth_filetime"]
         and positive(row.get("sdk_operation_id")), f"{stage}_receipt_identity_mismatch")
    if stage == "recover":
        prefix = report.get("recovery_prefix", {})
        need(all(row.get(public) == prefix.get(ipc) for public, ipc in
                 (("sdk_operation_id", "operation_id"), ("first_staging_id", "staging_id"),
                  ("first_failure_sequence", "sequence"), ("fixture_birth_filetime", "birth_filetime"))),
             "recover_receipt_prefix_mismatch")


def stage_run(stage, executable, private, evidence, env, report):
    name, _, ignored, _ = STAGES[stage]
    log = private / f"{stage}.log"
    if stage == "ordinary":
        code = launch_test(executable, name, ignored, env, log, report)
        report["outcome"] = test_outcome(log, code, name)
    else:
        holder_stage(stage, executable, private, env, report, log, name, ignored)
    if not report["outcome"]["admitted"]:
        raise StageRejected(stage, report["outcome"])
    require_receipts(stage, evidence, report)


def holder_stage(stage, executable, private, env, report, log, name, ignored):
    root = private / "owned-target"
    root.mkdir()
    with ExitStack() as cleanup:
        cleanup.callback(shutil.rmtree, root)
        (root / "ordinary.bin").write_bytes(SENTINEL)
        label, holder_secret = secrets.token_hex(16), secrets.token_hex(16)
        report.update(holder_handle_label=label, recovery_signals=0)
        child = subprocess.Popen([sys.executable, "-B", live.__file__, "holder", str(root),
                                  holder_secret, "--win32-fixture"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        holder = Holder(child, holder_secret, report)
        cleanup.callback(holder.close)
        holder.start()
        env = {**env, "SECTION32_WITNESS_LOCK_ROOT": str(root), "SECTION32_WITNESS_HANDLE_LABEL": label}
        coordinate = None
        if stage == "recover":
            listener = cleanup.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            listener.settimeout(0.02)
            nonce = secrets.token_hex(16)
            journal = cleanup.enter_context((private / "recovery-private.jsonl").open("x", encoding="utf-8"))
            # The eight-second ceiling begins before the consumer starts its SDK budget.
            deadline_ns = time.monotonic_ns() + 8_000_000_000
            env.update(SECTION32_WITNESS_COORD_PORT=str(listener.getsockname()[1]),
                       SECTION32_WITNESS_COORD_NONCE=nonce)

            def coordinate(consumer, birth):
                gate = RecoveryGate(nonce, label, deadline_ns, journal, holder, report,
                                    birth, RECOVERY_OPERATION_ID)
                service_recovery(listener, gate, consumer)

        code = launch_test(executable, name, ignored, env, log, report, coordinate, observe_birth=True)
        report["outcome"] = test_outcome(log, code, name)
        # A failed consumer stays the primary failure even if the subsequent probe fails.
        try:
            report["still_held_after_test"] = holder.command("probe").get("still_held")
            output = root / "out"
            report["destination_absent"] = not output.exists()
            report["sentinel_preserved"] = (root / "ordinary.bin").read_bytes() == SENTINEL
            if stage == "held":
                # The holder denies FILE_SHARE_READ, so enumerate only after it exits.
                holder.close()
            report["owned_entries_before_cleanup"] = len(list(root.iterdir()))
            if stage == "held":
                destination_still_absent = not output.exists()
                sentinel_still_preserved = (root / "ordinary.bin").read_bytes() == SENTINEL
                report["destination_absent"] = report["destination_absent"] and destination_still_absent
                report["sentinel_preserved"] = report["sentinel_preserved"] and sentinel_still_preserved
            elif output.is_file() and output.stat().st_size == 3:
                report.update(output_bytes=3, output_sha256=hashed(output))
        except Exception:
            if report["outcome"]["admitted"]:
                raise
        if not report["outcome"]["admitted"]:
            # Keep the process exit primary even if holder or target cleanup fails.
            try:
                cleanup.close()
            except Exception as issue:
                report["cleanup_issue"] = type(issue).__name__
            report["target_root_removed"] = not root.exists()
            raise StageRejected(stage, report["outcome"])
    report["target_root_removed"] = not root.exists()
    need(report["cleanup_release_confirmed"] and report["holder_exit"] == 0
         and "cleanup_issue" not in report and report["target_root_removed"]
         and report["sentinel_preserved"], f"{stage}_cleanup_or_sentinel_unconfirmed")
    if stage == "held":
        need(report["still_held_after_test"] is True and report["destination_absent"]
             and report["owned_entries_before_cleanup"] == 1, "held_file_effects_unconfirmed")
    else:
        need(report["still_held_after_test"] is False and report["recovery_signals"] == 1
             and "release_order" in report and report.get("output_sha256") == DATA_SHA256
             and report["owned_entries_before_cleanup"] == 2, "recover_file_effects_unconfirmed")


def hosted(crate, private, evidence, toolchain):
    summary = {stage: "not_run" for stage in STAGES}
    summary.update(shell_exit=2, raw_failure_exit=None, shell_exit_mapped=False)
    private_created = False
    receipt_written = False
    build_tree = BuildTreeState()
    receipt = evidence / "windows-witness-hosted.json"

    def write_receipt(mode):
        row = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False) + "\n"
        with receipt.open(mode, encoding="utf-8") as output:
            output.write(row)

    try:
        evidence.mkdir(mode=0o700, exist_ok=True)
        system = platform.system()
        summary.update(platform=system, architecture=platform.machine(), os_release=platform.release(),
                       os_version=platform.version() if system == "Windows" else None)
        private.mkdir(mode=0o700)
        private_created = True
        need(summary["platform"] == "Windows" and summary["architecture"].lower() in ("arm64", "aarch64"),
             "windows_arm64_runner_required")
        executable = compile_own(crate.resolve(strict=True), private, toolchain, build_tree)
        machine = pe_metadata(executable, False)
        summary["consumer_image_preflight"] = {"exe_sha256": hashed(executable), "machine": machine}
        need(machine == ARM64, "consumer_image_not_arm64")
        env = {key: value for key, value in os.environ.items()
               if not key.upper().startswith("SECTION32_WITNESS_") and key.upper() != "RUST_LOG"}
        env["SECTION32_DOWNLOAD_RECEIPTS"] = str(evidence)
        for stage in STAGES:
            summary[stage] = "failed"
            report = summary[f"{stage}_observation"] = {}
            stage_run(stage, executable, private, evidence, env, report)
            summary[stage] = "passed"
        summary["shell_exit"] = 0
    except BaseException as error:
        if not build_tree.confirmed:
            code = "build_tree_cleanup_unconfirmed"
            summary["shell_exit"] = 2
        elif not isinstance(error, Exception):
            raise
        else:
            code = str(error) if isinstance(error, Unavailable) else type(error).__name__
        summary["stop_reason"] = code
        if build_tree.confirmed and isinstance(error, StageRejected):
            summary["raw_failure_exit"] = error.raw_failure_exit
            summary["shell_exit"], summary["shell_exit_mapped"] = shell_failure_exit(error.raw_failure_exit)
        print(f"Section 32 Windows witness stopped: {code}.", file=sys.stderr)
    finally:
        try:
            write_receipt("x")
            receipt_written = True
        except (OSError, TypeError, ValueError) as error:
            print(f"Section 32 Windows witness could not write its receipt: {type(error).__name__}.",
                  file=sys.stderr)
            summary["shell_exit"] = 2
        finally:
            if private_created and build_tree.confirmed:
                try:
                    shutil.rmtree(private)
                except Exception as error:
                    summary["private_cleanup_issue"] = type(error).__name__
                    print(f"Section 32 Windows witness could not remove its private workspace: "
                          f"{type(error).__name__}.", file=sys.stderr)
                    if summary["shell_exit"] == 0:
                        summary.update(shell_exit=2, stop_reason="private_cleanup_failed")
                    if receipt_written:
                        try:
                            write_receipt("w")
                        except (OSError, TypeError, ValueError):
                            print("Section 32 Windows witness could not update its receipt.", file=sys.stderr)
    return summary["shell_exit"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("private", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("toolchain")
    args = parser.parse_args()
    try:
        return hosted(args.crate, args.private.resolve(), args.evidence.resolve(), args.toolchain)
    except Exception as error:
        print(f"Section 32 Windows witness stopped: {type(error).__name__}.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
