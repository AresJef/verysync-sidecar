"""Cargo test runner for recording independent native process creation events."""
import argparse
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

PHASES = ("before-control", "begin", "end", "after-control")
CASES = ("cli-partial", "upload-drop")
BUSINESS_CASES = {
    "s30-install-drop": "Target",
    "s30-install-previous": "Previous",
    "s30-install-missing": "Unconfirmed(FileUnverified)",
}
REOPEN_BOUNDARIES = ("before", "partial-reply", "after-reply")
REOPEN_CASES = {
    "upgrade": tuple("s31-upgrade-" + name for name in REOPEN_BOUNDARIES),
    "control": tuple(f"s31-{family}-{name}" for family in ("listener", "device", "local-sync")
                     for name in REOPEN_BOUNDARIES),
}


def record_linux(command, root, *, include_threads=False):
    strace = shutil.which("strace")
    if not strace:
        return subprocess.call(command), [], "strace missing"
    completed = subprocess.call([
        strace, "-ff", "-s", "0", "-ttt", "-o", str(root / "calls"),
        "-e", "trace=execve,execveat,clone,clone3,fork,vfork", "--", *command,
    ])
    events = []
    for path in sorted(root.glob("calls.*")):
        pid = int(path.suffix[1:])
        pending = None
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            fields = re.match(r"^(\d+\.\d+) (.+?)\s+=\s+(\d+)\s*$", line)
            if fields and fields[2].startswith("<... "):
                resumed = re.fullmatch(r"<\.\.\. (\w+) resumed>(.*)", fields[2])
                recorded, pending = pending, None
                if not resumed or not recorded or not recorded[1].startswith(resumed[1] + "("):
                    continue
                clock, started = recorded
                returned = fields[3]
                call = started + resumed[2]
                pending = None
            elif fields:
                clock, call, returned = fields.groups()
                pending = None
            elif start := re.match(r"^(\d+\.\d+) (.+?)\s*<unfinished \.\.\.>$", line):
                pending = start.groups()
                continue
            else:
                continue
            stamp = int(Decimal(clock) * 1_000_000_000)
            if call.startswith(("execve(", "execveat(")) and returned == "0":
                events.append({"time": stamp, "pid": pid, "parent": None, "event": "exec"})
            elif call.startswith(("clone(", "clone3(", "fork(", "vfork(")) and int(returned) > 0:
                thread = "CLONE_THREAD" in call
                if include_threads or not thread:
                    events.append({"time": stamp, "pid": int(returned), "parent": pid,
                                   "event": "thread" if thread else "create"})
        path.unlink()
    return completed, events, None if events else "no strace process events"


class DarwinForkObserver:
    def __init__(self, pid):
        import select
        self.select = select
        self.queue = select.kqueue()
        self.control = select.KQ_NOTE_FORK | select.KQ_NOTE_EXEC
        self.queue.control([select.kevent(
            pid, select.KQ_FILTER_PROC, select.KQ_EV_ADD | select.KQ_EV_CLEAR, self.control,
        )], 0, 0)

    def snapshot(self):
        flags = 0
        for event in self.queue.control(None, 8, 0):
            if event.flags & self.select.KQ_EV_ERROR:
                raise OSError("the owned process kevent returned an error")
            flags |= event.fflags
        return {
            "fork": bool(flags & self.select.KQ_NOTE_FORK),
            "root_exec": bool(flags & self.select.KQ_NOTE_EXEC),
        }

    def close(self):
        self.queue.close()


class WindowsJobObserver:
    def __init__(self, pid):
        import ctypes
        from ctypes import wintypes

        class Accounting(ctypes.Structure):
            _fields_ = [
                (name, ctypes.c_int64) for name in ("user", "kernel", "period_user", "period_kernel")
            ] + [(name, wintypes.DWORD) for name in ("faults", "total", "active", "terminated")]

        self.ctypes = ctypes
        self.accounting = Accounting
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.kernel = kernel
        for name, output, inputs in [
            ("CreateJobObjectW", wintypes.HANDLE, [ctypes.c_void_p, wintypes.LPCWSTR]),
            ("OpenProcess", wintypes.HANDLE, [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]),
            ("AssignProcessToJobObject", wintypes.BOOL, [wintypes.HANDLE, wintypes.HANDLE]),
            ("QueryInformationJobObject", wintypes.BOOL, [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]),
            ("CloseHandle", wintypes.BOOL, [wintypes.HANDLE]),
        ]:
            method = getattr(kernel, name)
            method.restype = output
            method.argtypes = inputs
        self.job = kernel.CreateJobObjectW(None, None)
        if not self.job:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            # The Job API requires SET_QUOTA and TERMINATE rights for admission.
            # The observer owns only this disposable test process and queries
            # counts after admission. The Job has no limits or kill-on-close.
            child = kernel.OpenProcess(0x0101, False, pid)
            if not child:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if not kernel.AssignProcessToJobObject(self.job, child):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                kernel.CloseHandle(child)
        except BaseException:
            self.close()
            raise

    def snapshot(self):
        record = self.accounting()
        if not self.kernel.QueryInformationJobObject(
            self.job, 1, self.ctypes.byref(record), self.ctypes.sizeof(record), None,
        ):
            raise self.ctypes.WinError(self.ctypes.get_last_error())
        return {"total": record.total, "active": record.active}

    def close(self):
        self.kernel.CloseHandle(self.job)


def record_bracketed(command, root, cases=CASES, *, child_observers=False):
    observer_class = {"darwin": DarwinForkObserver, "win32": WindowsJobObserver}[sys.platform]
    env = dict(os.environ, VERYSYNC_S29_PHASE_DIR=str(root))
    process = subprocess.Popen(command, env=env)
    frames = []
    failure = None
    observers = {}
    try:
        if not child_observers:
            observers[process.pid] = observer_class(process.pid)
        (root / "attached").touch()
        expected = {(name, phase) for name in cases for phase in PHASES}
        while process.poll() is None and expected:
            for name, phase in sorted(expected):
                stem = root / f"{name}-{phase}"
                if stem.with_suffix(".request").is_file():
                    observed_pid = process.pid
                    if child_observers:
                        observed_pid = int(stem.with_suffix(".request").read_text(encoding="ascii"))
                        if observed_pid <= 0 or observed_pid == process.pid:
                            raise ValueError("the recovery test did not identify a separate caller")
                    if observed_pid not in observers:
                        observers[observed_pid] = observer_class(observed_pid)
                    frame = {"case": name, "phase": phase, "pid": observed_pid,
                             "observed": observers[observed_pid].snapshot(), "unix_ns": time.time_ns()}
                    frames.append(frame)
                    if child_observers and phase == "after-control":
                        observers.pop(observed_pid).close()
                    stem.with_suffix(".response").touch()
                    expected.remove((name, phase))
            time.sleep(0.01)
    except (OSError, ValueError) as error:
        failure = f"kernel process observation failed: {error}"
        (root / "unavailable").touch()
    finally:
        for observer in observers.values():
            observer.close()
    return process.wait(), frames, failure


def start(command):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise ValueError("the native process observers require an isolated GitHub runner")
    root = Path(os.environ["VERYSYNC_S29_TRACE_DIR"])
    root.mkdir(mode=0o700)
    business = os.environ.get("VERYSYNC_S30_TRACE")
    reopen = os.environ.get("VERYSYNC_S31_TRACE_REOPEN")
    if reopen is not None and reopen not in REOPEN_CASES:
        raise ValueError("unknown section 31 process witness group")
    if business and business not in BUSINESS_CASES:
        raise ValueError("unknown named business upgrade witness")
    if sys.platform == "linux":
        method = "strace"
        status, events, diagnostic = record_linux(command, root, include_threads=bool(reopen))
        brackets = []
    else:
        method = {"darwin": "darwin_kqueue", "win32": "windows_job_total"}[sys.platform]
        status, brackets, diagnostic = record_bracketed(
            command, root, REOPEN_CASES[reopen] if reopen else (business,) if business else CASES,
            child_observers=bool(reopen),
        )
        events = []
    (root / "intermediate.json").write_text(json.dumps({
        "test_exit": status,
        "observer": method,
        "diagnostic": diagnostic,
        "events": events,
        "brackets": brackets,
        "business": bool(business),
        "business_case": business,
        "reopen": reopen,
    }), encoding="utf-8")
    return status


def read_test_rows(path, business=False, reopen=False):
    rows = []
    marker = "s31-recovery " if reopen else "s30-upgrade " if business else "s29-upgrade "
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if marker + "{" in line:
            rows.append(json.loads(line.split(marker, 1)[1]))
    return rows


def scoped_events(rows, events):
    lineage = {row["pid"] for row in rows}
    owned = []
    for item in sorted(events, key=lambda event: event["time"]):
        if item["pid"] in lineage or item["parent"] in lineage or item["parent"] is None:
            lineage.add(item["pid"])
            owned.append(item)
    return owned


def check_case(name, rows, events, method="strace", brackets=()):
    case = [row for row in rows if row["case"] == name]
    stages = {row["stage"]: row for row in case if row["stage"] in {
        "calibration-child", "begin-recovery", "end-recovery", "calibration-after", "original-receipt", "before-dispatch",
    }}
    if len(stages) != 6 or len({row["pid"] for row in case}) != 1 or any(
        sum(row["stage"] == stage for row in case) != 1 for stage in stages
    ):
        raise ValueError(f"{name}: missing same-attempt calibration or recovery boundaries")
    original, before, begin, end, after = (stages[key] for key in [
        "original-receipt", "calibration-child", "begin-recovery", "end-recovery", "calibration-after"
    ])
    receipt = original["detail"]["receipt"]
    op = receipt["operation_id"]
    if begin["detail"]["operation_id"] != op or end["detail"]["operation_id"] != op:
        raise ValueError(f"{name}: recovery used a receipt from a different attempt")
    if receipt["outcome"] != "unknown" or end["detail"]["original_outcome"] != "Unknown":
        raise ValueError(f"{name}: original unknown outcome was not preserved")
    expected = {"cli-partial": ("Previous", "old_sha256", "previous_program_sha256"),
                "upload-drop": ("Target", "target_sha256", "target_program_sha256")}
    desired, true_key, receipt_key = expected[name]
    final = end["detail"]
    digest = stages["before-dispatch"]["detail"][true_key]
    if final["comparison"] != desired or final["sdk_sha256"] != digest or final["true_sha256"] != digest or bytes(receipt[receipt_key]).hex() != digest:
        raise ValueError(f"{name}: outcome or program digest differs from the original case")
    if begin["detail"]["requests_seen"] != 1 or end["detail"]["requests_seen"] != 1:
        raise ValueError(f"{name}: recovery sent at least one new request")
    if not before["unix_ns"] <= begin["unix_ns"] < end["unix_ns"] <= after["unix_ns"]:
        raise ValueError(f"{name}: invalid recovery clock")
    if method == "strace":
        for control, minimum, maximum in [
            (before, original["unix_ns"], begin["unix_ns"]),
            (after, end["unix_ns"], after["unix_ns"]),
        ]:
            child = control["detail"]["pid"]
            if not any(
                item["pid"] == child and minimum <= item["time"] <= maximum for item in events
            ):
                raise ValueError(f"{name}: observer did not capture the short-lived calibration child {child}")
        during = [item for item in events if
                  begin["unix_ns"] - 1_000 <= item["time"] <= end["unix_ns"] + 1_000]
        if during:
            raise ValueError(f"{name}: recovery started a program or child process: {during}")
    else:
        verify_bracket(name, method, brackets, begin, end)
    return {
        "case": name,
        "operation_id": op,
        "begin_unix_ns": begin["unix_ns"],
        "end_unix_ns": end["unix_ns"],
        "additional_upgrade_requests": 0,
        "additional_started_processes": 0,
        "kernel_brackets": [row for row in brackets if row["case"] == name],
        "calibration_pids": [before["detail"]["pid"], after["detail"]["pid"]],
        "calibration_events": [item for item in events if item["pid"] in {
            before["detail"]["pid"], after["detail"]["pid"]
        }],
    }


def verify_bracket(name, method, brackets, begin, end, *, original_program_running=False):
    frames = sorted((row for row in brackets if row["case"] == name), key=lambda row: row["unix_ns"])
    if [row["phase"] for row in frames] != list(PHASES) or any(row["pid"] != begin["pid"] for row in frames):
        raise ValueError(f"{name}: missing independent kernel counter frames for the caller")
    if not frames[1]["unix_ns"] <= begin["unix_ns"] < end["unix_ns"] <= frames[2]["unix_ns"]:
        raise ValueError(f"{name}: independent kernel counters did not bracket the full operation")
    a, b, c, d = [row["observed"] for row in frames]
    if method == "darwin_kqueue":
        good = b["fork"] and not c["fork"] and d["fork"] and not any(
            row["root_exec"] for row in [b, c, d]
        )
    elif method == "windows_job_total":
        active_coverage = (
            1 <= c["active"] <= b["active"] == a["active"] and c["active"] == d["active"]
            if original_program_running else all(row["active"] == 1 for row in [a, b, c, d])
        )
        good = active_coverage and (
            b["total"] - a["total"], c["total"] - b["total"], d["total"] - c["total"]
        ) == (1, 0, 1)
    else:
        raise ValueError(f"unknown independent observer method: {method}")
    if not good:
        raise ValueError(f"{name}: kernel accounting did not prove short-child controls and zero creation: {frames}")


def verify_reopen(name, rows, events, method, brackets):
    case = [row for row in rows if row["case"] == name]
    stages = ["calibration-child", "begin-recovery", "end-recovery", "calibration-after"]
    if [row["stage"] for row in case] != stages or len({row["pid"] for row in case}) != 1:
        raise ValueError(f"{name}: missing calibration or independent recovering process")
    before, begin, end, after = case
    if not before["unix_ns"] < begin["unix_ns"] < end["unix_ns"] < after["unix_ns"]:
        raise ValueError(f"{name}: invalid recovery time range")
    if name.startswith("s31-upgrade-"):
        expected = {"comparison": "Target" if name.endswith("after-reply") else "Previous",
                    "original_outcome": None}
    elif name.startswith("s31-local-sync-"):
        expected = {"scope": "original_operation" if name.endswith("after-reply") else "unverified"}
    else:
        expected = {"scope": "current_state", "expected_fields": not name.endswith("before")}
    if end["detail"] != expected:
        raise ValueError(f"{name}: recovery evidence disagrees with the selected scenario")
    if method == "strace":
        # libtest and Tokio can call the OS from a task thread whose Linux
        # ID differs from the child application's process ID.
        task_threads = {begin["pid"]}
        for item in sorted(events, key=lambda row: row["time"]):
            if (item["event"] == "thread" and item["time"] <= end["unix_ns"]
                    and item["parent"] in task_threads):
                task_threads.add(item["pid"])
        child_ids = [before["detail"]["pid"], after["detail"]["pid"]]
        for child, earlier, later in [(child_ids[0], 0, begin["unix_ns"]),
                                      (child_ids[1], end["unix_ns"], after["unix_ns"])]:
            if not any(
                item["event"] == "create" and item["pid"] == child and item["parent"] in task_threads
                and earlier < item["time"] < later for item in events
            ):
                raise ValueError(f"{name}: strace missed calibration child {child}")
        if any(
            begin["unix_ns"] <= item["time"] <= end["unix_ns"] and (
                (item["event"] == "create" and item["parent"] in task_threads)
                or (item["event"] == "exec" and item["pid"] in task_threads)
            ) for item in events
        ):
            raise ValueError(f"{name}: the recovering process started or executed a child")
    else:
        verify_bracket(name, method, brackets, begin, end)
    return {"case": name, "recovering_pid": begin["pid"], "additional_started_processes": 0,
            "effect": expected, "rows": case}


def verify_reopen_wire(proof, lines):
    name = proof["case"]
    family, boundary = name.removeprefix("s31-").split("-", 1)
    if name.startswith("s31-local-sync-"):
        family, boundary = "local-sync", name.removeprefix("s31-local-sync-")
    prefix = (
        f"section31 upgrade processes boundary={boundary}"
        if family == "upgrade"
        else f"section31 control processes: family={family} boundary={boundary}"
    )
    matching = [line for line in lines if prefix + " " in line]
    if len(matching) != 1:
        raise ValueError(f"{name}: missing unique application and wire accounting")
    identities = re.search(r" A=(\d+) B=(\d+) ", matching[0])
    if not identities or int(identities[2]) != proof["recovering_pid"] or identities[1] == identities[2]:
        raise ValueError(f"{name}: wire accounting is for a different recovering process")
    if family == "upgrade":
        a_prefix = f"section31 upgrade {boundary} A request "
        b_prefix = f"section31 upgrade {boundary} B request "
        expected_write = ("POST", "/rest/system/upgrade/upload")
        expected_reads = 0
        if " B_requests=0 " not in matching[0]:
            raise ValueError(f"{name}: the independent listener did not confirm zero requests")
    else:
        a_prefix = f"{family} {boundary} A request "
        b_prefix = f"{family} {boundary} B request "
        expected_write = {
            "listener": ("PATCH", "/prefix/rest/config/gui"),
            "device": ("DELETE", "/prefix/rest/config/devices/"),
            "local-sync": ("POST", "/prefix/rest/localsync/jobs/job-a/run"),
        }[family]
        expected_reads = 6 if family != "local-sync" else 10 if boundary == "after-reply" else 0

    def requests(start):
        result = []
        for line in lines:
            if not line.startswith(start):
                continue
            sequence, method, route, version = line.removeprefix(start).split(" ", 3)
            if int(sequence) != len(result) + 1 or not version.startswith("HTTP/"):
                raise ValueError(f"{name}: wrong request sequence or protocol")
            result.append((method, route))
        return result

    a_requests, b_requests = requests(a_prefix), requests(b_prefix)
    writes = [(method, route) for method, route in a_requests if method != "GET"]
    if len(writes) != int(boundary != "before") or any(
        method != expected_write[0] or not route.startswith(expected_write[1])
        for method, route in writes
    ):
        raise ValueError(f"{name}: initiating request accounting disagrees with the chosen boundary")
    if len(b_requests) != expected_reads or any(method != "GET" for method, _ in b_requests):
        raise ValueError(f"{name}: recovering wire requests differed from the read-only contract")
    proof.update(initiating_pid=int(identities[1]), initiating_writes=len(writes),
                 recovering_reads=len(b_requests), recovering_writes=0)


def verify_business_case(name, rows, events, method, brackets):
    if name not in BUSINESS_CASES:
        raise ValueError(f"unknown business upgrade case {name}")
    target = name == "s30-install-drop"
    case = [row for row in rows if row["case"] == name]
    delivery_stage = "native-response-withheld" if target else "controlled-no-upstream-upload"
    required = ("calibration-child", "begin-business-operation", "first-admission-read-withheld",
                "admission-retry-native-reply", delivery_stage, "end-business-operation",
                "calibration-after", "verified-within-original-call")
    stages = {row["stage"]: row for row in case if row["stage"] in required}
    if set(stages) != set(required) or len({row["pid"] for row in case}) != 1 or any(
        sum(row["stage"] == stage for row in case) != 1 for stage in required
    ):
        raise ValueError(f"{name}: missing unique calibrated business-operation evidence")
    before, begin, first, retry, upstream, end, after, final = (stages[key] for key in required)
    ordered = [entry["unix_ns"] for entry in (begin, first, retry, upstream, end)]
    if (not before["unix_ns"] <= ordered[0]
            or any(left >= right for left, right in zip(ordered, ordered[1:]))
            or ordered[-1] > after["unix_ns"]):
        raise ValueError(f"{name}: admission, upload, and observer windows do not agree")
    if (first["detail"]["forwarded_reads"], first["detail"]["reply_bytes"]) != (0, 0):
        raise ValueError(f"{name}: the first read was not silent")
    if (retry["detail"]["native_status"], retry["detail"]["native_version"],
            retry["detail"]["forwarded_reads"]) != (200, "v2.33.1", 1):
        raise ValueError(f"{name}: the successful retry did not come from the pinned original engine")
    observed = final["detail"]
    resulting_hash = observed["observed_disk_sha256"]
    expected_hash = {"s30-install-drop": observed["target_sha256"],
                     "s30-install-previous": observed["previous_sha256"],
                     "s30-install-missing": None}[name]
    routed = [["GET", "/rest/system/version"], ["GET", "/rest/system/version"],
              ["GET", "/rest/system/status"], ["POST", "/rest/system/upgrade/upload"]]
    if (end["detail"]["operation_id"] != observed["operation_id"]
            or observed["disk_operation_id"] != observed["operation_id"]
            or observed["admission_attempts"] != 2
            or not observed["first_admission_timed_out"]
            or not observed["payload_preserved"] or not observed["original_reply_unknown"]
            or resulting_hash != expected_hash
            or observed["comparison"] != BUSINESS_CASES[name]
            or observed["previous_sha256"] == observed["target_sha256"]
            or observed["routes"] != routed
            or observed["forwarded_uploads"] != int(target)
            or observed["fixture_shutdowns"] != int(not target)):
        raise ValueError(f"{name}: installation/response/verification evidence is inconsistent")
    if target:
        if upstream["detail"]["upstream_status"] != 200 or upstream["detail"]["downstream_bytes"] != 0:
            raise ValueError(f"{name}: missing original native acknowledgement withheld from the SDK")
    else:
        fault = upstream["detail"]
        if (fault["sdk_uploads"], fault["forwarded_uploads"], fault["fixture_shutdowns"]) != (1, 0, 1):
            raise ValueError(f"{name}: rejected upload or independent fixture shutdown not proved")
        if (not fault["original_pid_observed_exited_without_a_subprocess"]
                or fault["program_temporarily_unavailable"] != (name == "s30-install-missing")
                or fault["stable_third_file_written_by_fixture"]):
            raise ValueError(f"{name}: wrong process exit or controlled program file condition")
    if method == "strace":
        for control, lower, upper in (
            (before, before["unix_ns"] - 5_000_000_000, begin["unix_ns"]),
            (after, end["unix_ns"], after["unix_ns"]),
        ):
            if not any(item["pid"] == control["detail"]["pid"]
                       and lower <= item["time"] <= upper for item in events):
                raise ValueError(f"{name}: short-lived process calibration was missed")
        direct_creations = [
            item for item in events if begin["unix_ns"] <= item["time"] <= end["unix_ns"]
            and (item["parent"] == begin["pid"] or item["pid"] == begin["pid"])
        ]
        if direct_creations:
            raise ValueError(f"{name}: the SDK caller created a process or executed another image in the observed window")
    else:
        verify_bracket(name, method, brackets, begin, end, original_program_running=True)
    return {
        "case": name, "operation_id": end["detail"]["operation_id"],
        "begin_unix_ns": begin["unix_ns"], "end_unix_ns": end["unix_ns"],
        "upload_submissions": 1, "sdk_process_creations": 0,
        "additional_uploads_during_readback": 0,
        "admission_attempts": 2, "first_admission_timed_out": True,
        "native_retry_status": retry["detail"]["native_status"],
        "disk_comparison": observed["comparison"], "disk_sha256": resulting_hash,
        "forwarded_uploads": observed["forwarded_uploads"], "fixture_shutdowns": observed["fixture_shutdowns"],
        "scope": "observed caller activity; native response and exit are separate evidence",
        "calibration_pids": [before["detail"]["pid"], after["detail"]["pid"]],
        "kernel_brackets": [row for row in brackets if row["case"] == name],
    }


def verify(args):
    if not args.trace.is_file():
        raise ValueError("native runner did not produce a process witness")
    evidence = json.loads(args.trace.read_text(encoding="utf-8"))
    reason = evidence["diagnostic"]
    business = evidence.get("business", False)
    reopen = evidence.get("reopen")
    rows = read_test_rows(args.log, business, reopen)
    events = scoped_events(rows, evidence["events"])
    if args.scoped_trace:
        args.scoped_trace.write_text(json.dumps({
            **evidence, "events": events,
        }, indent=2) + "\n", encoding="utf-8")
    if reason or evidence["test_exit"] != 0:
        report = {"coverage": "blocked", "observer": evidence["observer"],
                  "reason": reason or "native product operation did not pass",
                  "test_exit": evidence["test_exit"]}
    else:
        try:
            method = evidence["observer"]
            brackets = evidence.get("brackets", [])
            if reopen:
                cases = [verify_reopen(name, rows, events, method, brackets)
                         for name in REOPEN_CASES[reopen]]
                lines = args.log.read_text(encoding="utf-8", errors="replace").splitlines()
                for case in cases:
                    verify_reopen_wire(case, lines)
            elif business:
                cases = [verify_business_case(evidence["business_case"], rows, events, method, brackets)]
            else:
                cases = [check_case(name, rows, events, method, brackets) for name in CASES]
            report = {"coverage": "passed", "observer": evidence["observer"], "cases": cases}
        except ValueError as error:
            report = {"coverage": "blocked", "observer": evidence["observer"], "reason": str(error)}
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report))
    return 0 if report["coverage"] == "passed" else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--verify"]:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--trace", type=Path, required=True)
        parser.add_argument("--log", type=Path, required=True)
        parser.add_argument("--output", type=Path, required=True)
        parser.add_argument("--scoped-trace", type=Path)
        raise SystemExit(verify(parser.parse_args(sys.argv[2:])))
    raise SystemExit(start(sys.argv[1:]))
