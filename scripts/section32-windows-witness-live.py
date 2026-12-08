#!/usr/bin/env python3
"""Coordinate one private holder using a bounded stream of witness events."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import threading
import time

spec = importlib.util.spec_from_file_location(
    "witness_contract", Path(__file__).with_name("section32-windows-download-witness.py"))
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)
PREFIX = ("start", "registration_failed", "rollback_complete")
FRAME_LIMIT = 8192


def emit(stream, value):
    print(json.dumps(value, sort_keys=True), file=stream, flush=True)


class Journal:
    def __init__(self, path):
        self.file = path.open("x", encoding="utf-8")

    def record(self, kind, **fields):
        emit(self.file, {"kind": kind, "monotonic_ns": time.monotonic_ns(), **fields})
        os.fsync(self.file.fileno())

    def close(self):
        self.file.close()


class ReleaseGate:
    def __init__(self, case, binding, deadline_ns, journal, release):
        self.case = case
        self.binding = binding.copy()
        self.deadline_ns = deadline_ns
        self.journal = journal
        self.release = release
        self.prefix = []
        self.decision = "awaiting_observer"
        self.signals = 0

    @property
    def last_proved(self):
        return self.prefix[-1]["event"] if self.prefix else None

    def stop(self, reason):
        if self.decision in ("awaiting_observer", "held_control", "ordinary_control"):
            self.decision = reason
            self.journal.record("closed", reason=reason, last_proved=self.last_proved)

    def accept(self, event):
        if self.decision != "awaiting_observer":
            self.journal.record("ignored_after_decision", decision=self.decision)
            return
        now = time.monotonic_ns()
        if now >= self.deadline_ns:
            self.stop("deadline_reached")
            return
        if not isinstance(event, dict) or event.get("binding") != self.binding:
            self.stop("binding_mismatch")
            return
        expected = PREFIX[len(self.prefix)]
        if event.get("event") != expected:
            self.stop("unexpected_event")
            return
        stamp = event.get("monotonic_ns")
        if (type(stamp) is not int or stamp > now or stamp < 0
                or self.prefix and stamp <= self.prefix[-1]["monotonic_ns"]):
            self.stop("invalid_event_clock")
            return
        if expected == "start":
            if event.get("handle_held") is not True or event.get("source_sha256") != contract.SAMPLE:
                self.stop("start_evidence_missing")
                return
        if expected == "registration_failed":
            if not (event.get("sdk_variant") == "LocalIo" and event.get("stage") == contract.REGISTER
                    and type(event.get("os_code")) is int and event["os_code"] == 32
                    and type(event.get("attempt")) is int and event["attempt"] == 1
                    and event.get("handle_held") is True):
                self.stop("registration_os32_missing")
                return
        if expected == "rollback_complete":
            try:
                contract.bound_events({"binding": self.binding, "events": [*self.prefix, event]}, PREFIX)
                contract.registration_prefix([*self.prefix, event])
                contract.require(type(event.get("attempt")) is int
                                 and type(event.get("sdk_body_attempts")) is int
                                 and type(event.get("service_body_arrivals")) is int,
                                 "rollback counters are not numeric observations")
            except (TypeError, ValueError):
                self.stop("rollback_evidence_missing")
                return
        # Persist the real prefix before any recovery signal leaves this process.
        self.journal.record("accepted", event=event)
        self.prefix.append(event)
        if expected != "rollback_complete":
            return
        if self.case != "recover":
            self.decision = "held_control"
            self.journal.record("hold_preserved")
            return
        if time.monotonic_ns() >= self.deadline_ns:
            self.stop("deadline_after_journal")
            return
        self.journal.record("recovery_signal_pending", binding=self.binding, deadline_ns=self.deadline_ns)
        if time.monotonic_ns() >= self.deadline_ns:
            self.stop("deadline_before_signal")
            return
        self.decision = "recovery_signal_sent"
        self.signals += 1
        # Holding side independently checks expiry before it closes the handle.
        ack = self.release(self.deadline_ns)
        self.journal.record("holder_response", acknowledgement=ack)
        if ack.get("recovery_released") is not True:
            self.decision = "holder_refused_recovery"
        elif type(ack.get("closed_ns")) is not int or ack["closed_ns"] >= self.deadline_ns:
            self.decision = "release_completion_not_in_deadline"


class Stream:
    """Read bounded newline frames with a wall timeout, including on Windows pipes."""

    def __init__(self, stream):
        self.queue = queue.Queue(maxsize=4)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.read, args=(stream,), daemon=True)
        self.thread.start()

    def put(self, event):
        while not self.stop.is_set():
            try:
                self.queue.put(event, timeout=0.1)
                return
            except queue.Full:
                pass

    def read(self, stream):
        try:
            while not self.stop.is_set():
                raw = stream.readline(FRAME_LIMIT + 1)
                if not raw:
                    self.put(("eof", None))
                    return
                if len(raw) > FRAME_LIMIT or not raw.endswith(b"\n"):
                    self.put(("invalid", None))
                    return
                try:
                    self.put(("event", json.loads(raw)))
                except (UnicodeError, ValueError):
                    self.put(("invalid", None))
                    return
        finally:
            stream.close()

    def next(self, timeout):
        try:
            return self.queue.get(timeout=max(0, timeout))
        except queue.Empty:
            return ("timeout", None)

    def close(self):
        self.stop.set()


def pipewrite(stream, event):
    stream.write((json.dumps(event, sort_keys=True) + "\n").encode())
    stream.flush()


def wait_owned(child, timeout=2):
    try:
        return child.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        # Popen owns the handle; avoid even a lookup of a user process.
        child.terminate()
        try:
            return child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            return child.wait(timeout=2)


def open_private_lock(path, native):
    if not native:
        import fcntl
        file = path.open("r+b")
        fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return file.close

    # The handle mode matches the existing private Windows held-handle test.
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel32.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    close = kernel32.CloseHandle
    close.argtypes = (wintypes.HANDLE,)
    close.restype = wintypes.BOOL
    handle = create(str(path), 0x80000000, 0x2 | 0x4, None, 3, 0x02000000, None)
    if handle in (None, ctypes.c_void_p(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())

    def close_handle():
        if not close(handle):
            raise ctypes.WinError(ctypes.get_last_error())

    return close_handle



def win32_self_birth():
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = (wintypes.HANDLE, *(ctypes.POINTER(wintypes.FILETIME),) * 4)
    kernel.GetProcessTimes.restype = wintypes.BOOL
    rows = [wintypes.FILETIME() for _ in range(4)]
    if not kernel.GetProcessTimes(kernel.GetCurrentProcess(), *(ctypes.byref(row) for row in rows)):
        raise ctypes.WinError(ctypes.get_last_error())
    return (rows[0].dwHighDateTime << 32) | rows[0].dwLowDateTime

def holder(path, token, native):
    release = open_private_lock(path, native)
    try:
        receipt = {"status": "holding", "owner_pid": os.getpid(), "handle": token,
                   "source": "win32_directory" if native else "posix_advisory_fixture"}
        if native:
            receipt["owner_birth_filetime"] = win32_self_birth()
        emit(sys.stdout, receipt)
        for line in sys.stdin:
            request = json.loads(line)
            if request.get("handle") != token:
                emit(sys.stdout, {"recovery_released": False, "reason": "holder_identity_mismatch"})
                continue
            command = request.get("command")
            if command == "cleanup":
                if release is not None:
                    release()
                    release = None
                emit(sys.stdout, {"cleanup_released": True, "handle": token})
                return 0
            if command == "probe":
                emit(sys.stdout, {"handle": token, "still_held": release is not None})
                continue
            now = time.monotonic_ns()
            if (command != "recover" or release is None
                    or type(request.get("deadline_ns")) is not int or now >= request["deadline_ns"]):
                emit(sys.stdout, {"recovery_released": False, "reason": "holder_release_ineligible"})
                continue
            release()
            release = None
            emit(sys.stdout, {"recovery_released": True, "handle": token,
                              "observed_before_close_ns": now, "closed_ns": time.monotonic_ns()})
    finally:
        if release is not None:
            release()
    return 0


def produce():
    plan = json.load(sys.stdin)
    binding = plan["binding"]
    if os.getpid() != binding["pid"]:
        return 2
    for frame in plan["frames"]:
        event = {**frame, "binding": binding.copy(), "monotonic_ns": time.monotonic_ns()}
        foreign = event.pop("foreign", None)
        if foreign:
            event["binding"][foreign] = "foreign" if foreign != "pid" else binding["pid"] + 1
        emit(sys.stdout, event)
    if plan["termination"] == "wait":
        time.sleep(5)
    elif plan["termination"] == "exit":
        return 37
    elif plan["termination"] == "bad_frame":
        print("not-json", flush=True)
    else:
        emit(sys.stdout, {"end": True})
    return 0


def held_by_other(path):
    import fcntl
    with path.open("r+b") as file:
        try:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


def synthetic_case(directory, name, case, frames, termination):
    directory.mkdir(mode=0o700)
    journal = Journal(directory / "events.jsonl")
    lock = directory / "fixture-lock"
    lock.write_bytes(b"owned synthetic lock")
    authorizations = []
    nonce = secrets.token_hex(8)
    lock_child = None
    lock_stream = None
    source = None
    source_stream = None
    cleanup = case == "ordinary"
    handle_was_held = False
    try:
        if case != "ordinary":
            lock_child = subprocess.Popen(
                [sys.executable, "-B", __file__, "holder", str(lock), nonce],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            lock_stream = Stream(lock_child.stdout)
            status, hello = lock_stream.next(2)
            if status != "event" or hello != {"status": "holding", "owner_pid": lock_child.pid,
                                               "handle": nonce, "source": "posix_advisory_fixture"}:
                raise RuntimeError("owned fixture holder did not establish its initial state")
            journal.record("holder_started", **hello)
            assert held_by_other(lock)
        source = subprocess.Popen([sys.executable, "-B", __file__, "produce"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        source_stream = Stream(source.stdout)
        binding = {"run": "synthetic", "operation": name, "pid": source.pid,
                   "process_start": time.monotonic_ns(), "target": "temporary-out", "handle": nonce}
        deadline = time.monotonic_ns() + (350_000_000 if termination == "wait" else 2_000_000_000)

        def request_release(until):
            authorizations.append(until)
            pipewrite(lock_child.stdin, {"command": "recover", "handle": nonce, "deadline_ns": until})
            state, reply = lock_stream.next(2)
            if (state != "event" or not isinstance(reply, dict)
                    or reply.get("handle") != nonce):
                return {"recovery_released": False, "reason": "unconfirmed_holder_ack"}
            return reply

        gate = ReleaseGate(case, binding, deadline, journal, request_release)
        if case == "ordinary":
            gate.decision = "ordinary_control"
        pipewrite(source.stdin, {"binding": binding, "frames": frames, "termination": termination})
        source.stdin.close()
        while True:
            status, frame = source_stream.next((deadline - time.monotonic_ns()) / 1e9)
            if status != "event":
                gate.stop({"timeout": "deadline_reached", "invalid": "invalid_observer_frame",
                           "eof": "observer_exited"}[status])
                break
            if frame == {"end": True}:
                if gate.decision == "awaiting_observer":
                    gate.stop("incomplete_prefix")
                break
            gate.accept(frame)
        if lock_child is not None:
            handle_was_held = held_by_other(lock)
            journal.record("independent_lock_read", held=handle_was_held)
    finally:
        if source is not None:
            if source.poll() is None and termination == "wait":
                source.terminate()
            source_code = wait_owned(source)
            source_stream.close()
            journal.record("observer_process_exit", exit=source_code)
        if lock_child is not None:
            if lock_child.poll() is None:
                if lock_stream is not None:
                    pipewrite(lock_child.stdin, {"command": "cleanup", "handle": nonce})
                    status, ack = lock_stream.next(2)
                    cleanup = status == "event" and ack == {"cleanup_released": True, "handle": nonce}
                lock_child.stdin.close()
            holder_code = wait_owned(lock_child)
            lock_stream.close()
            journal.record("cleanup_holder_exit", exit=holder_code, cleanup_released=cleanup)
            cleanup = cleanup and not held_by_other(lock)
        journal.close()
    receipt = {"kind": "synthetic_live_process_control", "case": case,
               "recovery_count": len(authorizations), "last_proved": gate.last_proved,
               "decision": gate.decision, "failed_hold_until_cleanup": handle_was_held,
               "holder_exited": lock_child is None or lock_child.poll() == 0,
               "source_exited": source.poll() is not None, "cleanup_released": cleanup}
    (directory / "summary.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("produce")
    held = commands.add_parser("holder")
    held.add_argument("path", type=Path)
    held.add_argument("token")
    held.add_argument("--win32-fixture", action="store_true")
    args = parser.parse_args()
    if args.command == "produce":
        return produce()
    return holder(args.path, args.token, args.win32_fixture)


if __name__ == "__main__":
    raise SystemExit(main())
