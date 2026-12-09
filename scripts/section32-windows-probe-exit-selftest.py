#!/usr/bin/env python3
"""Exercise the hosted witness with real Bash, pipes, sockets and owned fixtures."""
import argparse
from contextlib import ExitStack
import ctypes
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import time
from unittest.mock import MagicMock, Mock, patch


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HOLDER = """
import importlib.util, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("holder", sys.argv[1])
holder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(holder)
lock = holder.open_private_lock
holder.open_private_lock = lambda root, native: lock(root / "ordinary.bin", False)
holder.win32_self_birth = lambda: 1
raise SystemExit(holder.holder(Path(sys.argv[2]), sys.argv[3], True))
"""

NEGATIVES = {
    "wrong-birth-first": {"birth_filetime": 1235},
    "wrong-operation-first": {"operation_id": 2},
    "missing-operation": {"operation_id": None},
    "wrong-pid": {"pid": 0},
    "wrong-handle": {"handle_label": "another-handle"},
    "wrong-nonce": {"nonce": "another-nonce"},
    "wrong-os": {"os_code": 5},
    "unrolled": {"rollback_complete": False},
    "no-retry": {"will_retry": False},
    "body-arrived": {"service_body_arrivals": 1},
    "zero-budget": {"remaining_millis": 0},
    "bad-staging": {"staging_id": "bad"},
    "bool-os": {"os_code": True},
    "expired": {},
    "journal-failed": {},
}
RECOVERY_CASES = {"ok", "duplicate", "foreign-operation", "wrong-then-correct",
                  "write-error", "cleanup-error", "directory-read-blocked", *NEGATIVES}


def diagnostic_snapshot(stage, first_id, first_sequence):
    def event(sequence, name, detail):
        return {"sequence": sequence, "elapsed_millis": sequence, "remaining_millis": 8000 - sequence,
                "phase": "checking", "kind": {"event": name, "detail": detail}}

    events = [event(0, "phase", "checking")]
    if stage != "ordinary":
        events.append(event(first_sequence, "download_staging_setup_failed", {
            "attempt": 1, "staging_id": first_id, "cause": {"cause": "local_io"},
            "raw_os_error": 32, "rollback_complete": True, "will_retry": stage == "recover",
        }))
    if stage != "held":
        events.append(event(first_sequence + 1, "download_staging_ready", {
            "attempt": 2 if stage == "recover" else 1, "staging_id": "b" * 32,
        }))
    return {"schema": 1, "operation_id": 1, "events": events, "omitted_events": 0,
            "first_failure": None, "last_verified_read": None, "writes": {}, "completion": None}


def emit_fixture_receipts(probe, stage, frame):
    _, label, _, extra = probe.STAGES[stage]
    evidence = Path(os.environ["SECTION32_DOWNLOAD_RECEIPTS"])
    body = int(stage != "held")
    first_id = frame["staging_id"] if frame else "0" * 32
    first_sequence = frame["sequence"] if frame else 3
    start = {"kind": "download_start", "operation": label, "phase": "controlled",
             "file": "item", "unix_ns": 1, "budget_ms": 8000}
    terminal = {**start, "kind": "download_end", "elapsed_ms": 2, "remaining_ms": 7998,
                "source_digest_ready": True, "outer_error": None, "initial_error": None,
                "error": None, "cleanup_error": None, "sdk_body_attempts": body,
                "service_body_arrivals": body, "service_responses": [], "client_body_observation": None,
                "modifying_reply": None, "staged_bytes": 3 * body, "staging_retained": False,
                "published": bool(body), "completion": None,
                "sdk_diagnostics": diagnostic_snapshot(stage, first_id, first_sequence), "sentinel_preserved": True,
                "destination": {"sha256": probe.DATA_SHA256} if body else None}
    (evidence / f"download-{label}.jsonl").write_text(
        json.dumps(start) + "\n" + json.dumps(terminal) + "\n")
    (evidence / f"wire-{label}.json").write_text(json.dumps({
        "operation": label, "all_requests": 4 + 4 * body, "non_body_requests": 4 + 3 * body,
        "body_gets": body, "fixture_server_cleanup": "joined",
    }))
    if extra:
        detail = {"kind": "same_call_recovery_witness" if body else "held_terminal_witness",
                  "fixture_pid": os.getpid(), "fixture_birth_filetime": 1234,
                  "holder_handle_label": os.environ["SECTION32_WITNESS_HANDLE_LABEL"],
                  "sdk_operation_id": frame["operation_id"] if body else 1,
                  "first_staging_id": first_id, "first_failure_sequence": first_sequence,
                  "failed_attempts": 1, "sdk_body_attempts": body, "service_body_arrivals": body,
                  "published": bool(body), "sentinel_preserved": True, "files_remaining": 1 + body}
        if body:
            detail.update(final_staging_id="b" * 32, ready_sequence=first_sequence + 1, ready_attempt=2,
                          all_failed_rolled_back=True, recovery_signal_sent=True, recovery_released=True,
                          output_bytes=3, output_sha256=probe.DATA_SHA256)
        else:
            detail.update(initial_registration_observed=True, same_operation_rollback_observed=True,
                          first_os_code=32, external_holder=True, synthetic_target="out",
                          files_remaining=None, directory_read_blocked_os_code=32,
                          receipt_operation=label, reported_source_sha256=probe.DATA_SHA256)
        (evidence / extra).write_text(json.dumps(detail))


def exchange(frame):
    port = int(os.environ["SECTION32_WITNESS_COORD_PORT"])
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
        conn.sendall((json.dumps(frame) + "\n").encode())
        with conn.makefile("rb") as reply:
            return json.loads(reply.readline(1024))


def consumer(probe, stage, case):
    name = probe.STAGES[stage][0]
    frame = None
    if stage == "recover":
        frame = {"nonce": os.environ["SECTION32_WITNESS_COORD_NONCE"],
                 "pid": os.getpid(), "birth_filetime": 1234, "operation_id": 1,
                 "handle_label": os.environ["SECTION32_WITNESS_HANDLE_LABEL"],
                 "attempt": 1, "staging_id": "a" * 32, "cause": "local_io", "os_code": 32,
                 "rollback_complete": True, "will_retry": True, "sequence": 3,
                 "remaining_millis": 5000, "sdk_body_attempts": 0, "service_body_arrivals": 0}
        if case in NEGATIVES:
            fields = frame | NEGATIVES[case]
            if case == "missing-operation":
                del fields["operation_id"]
            assert exchange(fields) == {"recovery_released": False}
            return 7
        if case in RECOVERY_CASES:
            if case == "wrong-then-correct":
                assert exchange(frame | {"birth_filetime": 1235}) == {"recovery_released": False}
                assert exchange(frame | {"operation_id": 2}) == {"recovery_released": False}
            answer = exchange(frame)
            assert answer["recovery_released"] is True and answer["closed_ns"] < answer["deadline_ns"]
            if case == "duplicate":
                assert exchange(frame) == {"recovery_released": False}
            if case == "foreign-operation":
                assert exchange(frame | {"operation_id": 2}) == {"recovery_released": False}
            (Path(os.environ["SECTION32_WITNESS_LOCK_ROOT"]) / "out").write_bytes(b"abc")
    if case == "seven" and stage == "ordinary":
        return 7
    if case == "signal" and stage == "ordinary":
        os.kill(os.getpid(), signal.SIGKILL)
    if case in {"held-wide", "held-pipe-wide"} and stage == "held":
        return 7
    if case == "recover-wide" and stage == "recover":
        return 7
    emit_fixture_receipts(probe, stage, frame)
    if case != "missing-pass":
        print(f"test {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored")
    return 0


def fixture(probe, script, root, case):
    evidence = root / "evidence"
    private = root / "private"
    crate = root / "fixture.crate"
    crate.touch()
    image = root / "fixture.exe"
    dos = bytearray(88)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 60, 64)
    dos[64:68] = b"PE\0\0"
    struct.pack_into("<H", dos, 68, probe.ARM64)
    image.write_bytes(dos)
    if case == "write-error":
        evidence.mkdir()
        (evidence / "windows-witness-hosted.json").mkdir()
    if case == "existing-private":
        private.mkdir()
        (private / "external-sentinel").write_bytes(b"keep this existing directory")
    if case in {"build-timeout", "build-root-first"}:
        with tarfile.open(crate, "w:gz") as archive:
            archive.add(image, arcname="fixture/owned-fixture.exe")

    popen = subprocess.Popen
    launch = probe.launch_test
    compile_own = probe.compile_own
    stop_tree = probe.stop_build_tree
    rmtree = probe.shutil.rmtree
    accept = probe.RecoveryGate.accept
    command = probe.Holder.command
    children = []
    holders = []
    held_enumerations = 0
    iterdir = Path.iterdir
    terminated_descendant = None
    durable = False
    fsync = os.fsync

    def start(argv, **kwargs):
        is_holder = "--win32-fixture" in argv
        if argv[0] == "cargo":
            argv = [sys.executable, "-B", "-c",
                    "import subprocess,sys,time; "
                    "child=subprocess.Popen([sys.executable,'-B','-c','import time; time.sleep(60)']); "
                    "print('descendant:',child.pid,flush=True); time.sleep(float(sys.argv[1]))",
                    "0" if case == "build-root-first" else "60"]
        elif is_holder:
            argv = [sys.executable, "-B", "-c", HOLDER, probe.live.__file__, argv[-3], argv[-2]]
        elif argv[0] == str(image):
            stage, = [key for key, value in probe.STAGES.items() if value[0] == argv[1]]
            argv = [sys.executable, "-B", str(script), str(Path(probe.__file__)), str(root),
                    "--consumer", stage, "--case", case]
        child = popen(argv, **kwargs)
        children.append(child)
        if is_holder:
            holders.append(child)
        return child

    def windows_iterdir(path):
        nonlocal held_enumerations
        if path == private / "owned-target" and len(holders) == 1:
            if holders[0].poll() is None:
                raise PermissionError(32, "directory read blocked by the held fixture")
            held_enumerations += 1
        return iterdir(path)

    def exit_override(executable, name, *args, **kwargs):
        code = launch(executable, name, *args, **kwargs)
        stage, = [key for key, value in probe.STAGES.items() if value[0] == name]
        overrides = {"wide-256": ("ordinary", 256), "wide-windows": ("ordinary", 2147942430),
                     "bool-true": ("ordinary", True),
                     "bool-false": ("ordinary", False), "held-wide": ("held", 2147942430),
                     "held-pipe-wide": ("held", 512), "recover-wide": ("recover", 256)}
        if case in overrides and stage == overrides[case][0]:
            return overrides[case][1]
        return code

    def check_disk(fd):
        nonlocal durable
        if case == "journal-failed":
            raise OSError("synthetic private journal failure")
        fsync(fd)
        durable = True

    def observe_command(holder, action, **kwargs):
        if action == "recover":
            assert durable and (private / "recovery-private.jsonl").stat().st_size > 0
        if action == "probe" and case == "held-pipe-wide":
            raise OSError("synthetic private pipe failure")
        return command(holder, action, **kwargs)

    def accept_frame(gate, frame, process):
        if case == "expired":
            gate.deadline_ns = 0
        before_claim = gate.claimed
        before_bytes = (private / "recovery-private.jsonl").stat().st_size
        before_signals = gate.report["recovery_signals"]
        result = accept(gate, frame, process)
        if not result["recovery_released"] and case != "journal-failed":
            assert gate.claimed is before_claim
            assert (private / "recovery-private.jsonl").stat().st_size == before_bytes
            assert gate.report["recovery_signals"] == before_signals
            if not before_claim:
                assert before_bytes == 0 and before_signals == 0
                assert gate.holder.command("probe")["still_held"] is True
        return result

    def check_build_cleanup(process):
        nonlocal terminated_descendant
        label, raw_pid = (private / "build.log").read_text().split()
        assert label == "descendant:"
        descendant = int(raw_pid)
        if case == "build-root-first":
            assert process.poll() == 0
            os.kill(descendant, 0)  # The ordinary root exit left a live process group member.
        stop_tree(process)
        deadline = time.monotonic() + 2
        while True:
            state = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(descendant)],
                                   capture_output=True, text=True, check=False).stdout.strip()
            if not state or state.startswith("Z"):
                break
            assert time.monotonic() < deadline
            time.sleep(0.01)
        terminated_descendant = descendant

    def remove_private(path):
        rmtree(path)
        if case == "cleanup-error" and path == private:
            raise OSError("synthetic private cleanup failure")

    with ExitStack() as patches:
        for target, key, value in (
            (probe.platform, "system", lambda: "Darwin" if case == "wrong-platform" else "Windows"),
            (probe.platform, "machine", lambda: "ARM64"),
            (probe.platform, "version", lambda: "10.0.22621"),
            (probe, "compile_own", compile_own if case in {"build-timeout", "build-root-first", "build-invalid-package"}
             else lambda *_: image),
            (probe, "BUILD_TIMEOUT_SECONDS", 1),
            (probe, "stop_build_tree", check_build_cleanup),
            (probe.subprocess, "Popen", start),
            (probe, "launch_test", exit_override),
            (probe, "consumer_birth_filetime", lambda process: 1234),
            (probe.shutil, "rmtree", remove_private),
            (probe.os, "fsync", check_disk),
            (probe.Holder, "command", observe_command),
            (probe.RecoveryGate, "accept", accept_frame),
        ):
            patches.enter_context(patch.object(target, key, value))
        if case == "directory-read-blocked":
            patches.enter_context(patch.object(Path, "iterdir", windows_iterdir))
        code = probe.hosted(crate, private, evidence, "1.85.0")
    if case == "directory-read-blocked" and code == 0:
        assert held_enumerations == 1
    assert all(child.poll() is not None for child in children)
    if case == "existing-private":
        assert sorted(path.name for path in private.iterdir()) == ["external-sentinel"]
        assert (private / "external-sentinel").read_bytes() == b"keep this existing directory"
    else:
        assert not private.exists()
    if case in {"build-timeout", "build-root-first"}:
        assert terminated_descendant is not None
    if case == "build-invalid-package":
        assert not children
    return code


def bash_case(probe_path, script, root, case, expected):
    root.mkdir()
    if case == "entry-error":
        (root / "evidence").touch()
        argv = [sys.executable, "-B", str(probe_path), str(root / "fixture.crate"),
                str(root / "private"), str(root / "evidence"), "1.85.0"]
    elif case == "probe-not-started":
        (root / "evidence").mkdir()
        argv = ["/bin/bash", "-c", "exit 7"]
    else:
        argv = [sys.executable, "-B", str(script), str(probe_path), str(root), "--case", case]
    completed = subprocess.run(
        ["/bin/bash", "-c", '"$@"; code=$?; printf "%s\\n" "$code"; exit "$code"', "self-test", *argv],
        capture_output=True, text=True, timeout=30,
    )
    assert completed.returncode == expected and completed.stdout.strip() == str(expected), completed
    assert str(root) not in completed.stderr and "Traceback" not in completed.stderr, completed
    path = root / "evidence/windows-witness-hosted.json"
    if case != "entry-error":
        (root / "evidence/exit-windows-witness.json").write_text(json.dumps({
            "stage": "windows-witness", "exit": expected,
        }))
    if case in {"entry-error", "write-error", "probe-not-started"}:
        assert not path.is_file()
        if case == "write-error":
            path.rmdir()  # Keep the real Bash receipt and files written before the hosted write failed.
        return {"case": case, "bash_exit": expected, "receipt_written": False}
    summary = json.loads(path.read_bytes())
    assert summary["shell_exit"] == expected, summary
    raw = {"wide-256": 256, "wide-windows": 2147942430, "signal": -9, "seven": 7,
           "held-wide": 2147942430, "held-pipe-wide": 512, "recover-wide": 256}
    assert summary["raw_failure_exit"] == (7 if case in NEGATIVES else raw.get(case)), summary
    assert summary["shell_exit_mapped"] is (expected == 86), summary
    result = {"case": case, "bash_exit": expected, "raw_failure_exit": summary["raw_failure_exit"],
              "states": [summary[stage] for stage in ("ordinary", "held", "recover")]}
    expected_states = ["passed", "passed", "passed"] if expected == 0 else ["failed", "not_run", "not_run"]
    early_failures = {"wrong-platform": "windows_arm64_runner_required",
                      "existing-private": "FileExistsError", "build-timeout": "TimeoutExpired",
                      "build-root-first": "exactly_one_own_consumer_required",
                      "build-invalid-package": "ReadError"}
    if case in early_failures:
        expected_states = ["not_run"] * 3
        assert summary["stop_reason"] == early_failures[case]
    if case == "cleanup-error":
        expected_states = ["passed"] * 3
        assert summary["stop_reason"] == "private_cleanup_failed" and summary["private_cleanup_issue"] == "OSError"
    if case.startswith("held-"):
        expected_states = ["passed", "failed", "not_run"]
    if case in NEGATIVES or case == "recover-wide":
        expected_states = ["passed", "passed", "failed"]
    assert result["states"] == expected_states, summary
    if case == "directory-read-blocked":
        held = summary["held_observation"]
        assert held["still_held_after_test"] is True
        assert held["cleanup_release_confirmed"] is True
        assert held["owned_entries_before_cleanup"] == 1
        assert held["target_root_removed"] is True
        result["held_directory_entries_after_release"] = held["owned_entries_before_cleanup"]
    for stage in ("held", "recover"):
        if summary[stage] != "not_run":
            observation = summary[f"{stage}_observation"]
            assert observation["holder_exit"] == 0 and observation["target_root_removed"], summary
            assert observation["cleanup_release_confirmed"] and observation["consumer_reaped"], summary
            signals = int(stage == "recover" and case in RECOVERY_CASES - NEGATIVES.keys())
            assert observation["recovery_signals"] == signals, summary
            if stage == "recover":
                if case in NEGATIVES:
                    assert observation["still_held_after_test"] is True
                result["recovery_signals"] = signals
    return result


def windows_job_control(probe, root, scenario):
    root.mkdir()
    evidence, private, crate = (root / name for name in ("evidence", "private", "fixture.crate"))
    crate.touch()
    argv = ["cargo", "+1.85.0", "test"]
    events = []
    build_code = None
    configured = False
    assigned = False
    remaining = iter([2, 0] if scenario in {"root-first", "interrupt-sleep"}
                     else [1] if scenario == "active-timeout" else [0])

    class CommandPipe(io.BytesIO):
        def write(self, data):
            assert assigned and events[-1] == "assign"
            assert json.loads(data) == argv and data.endswith(b"\n")
            events.append("command")
            return super().write(data)

    child = Mock(pid=123)
    child.stdin = CommandPipe()
    child._handle = MagicMock()
    child._handle.__int__.return_value = 303
    child._handle.Close.side_effect = lambda: events.append("close-process")
    child.poll.return_value = None
    child.kill.side_effect = lambda: events.append("kill-unassigned")

    def wait(timeout):
        assert timeout > 0 or scenario == "active-timeout"
        if "terminate" in events:
            events.append("reap")
            if scenario == "interrupt-reap":
                raise KeyboardInterrupt
            return 0
        assert child.stdin.closed
        events.append("wait")
        if scenario == "timeout":
            raise subprocess.TimeoutExpired("owned trampoline", timeout)
        if scenario == "wait-exception":
            raise RuntimeError("synthetic wait exception")
        if scenario == "root-first":
            child.poll.return_value = 0
        return 7 if scenario == "nonzero" else 0

    child.wait.side_effect = wait
    kernel = Mock()

    def create(security, name):
        assert (security, name) == (None, None)
        events.append("create")
        return 404

    def configure(handle, info, buf, size):
        nonlocal configured
        assert (handle, info, size) == (404, 9, 144)
        assert ctypes.sizeof(probe.JobExtendedLimits) == 144
        limits = ctypes.cast(buf, ctypes.POINTER(probe.JobExtendedLimits)).contents
        assert limits.BasicLimitInformation.LimitFlags == 0x2000
        events.append("configure")
        configured = True
        return 1

    def launch(command, **kwargs):
        assert configured and not assigned and not events.count("command")
        assert command[:6] == [sys.executable, "-I", "-S", "-B", "-c", command[-1]]
        assert "json.loads(sys.stdin.readline())" in command[-1]
        assert kwargs["stdin"] == subprocess.PIPE and "creationflags" not in kwargs
        events.append("launch")
        return child

    def assign(job, process_handle):
        nonlocal assigned
        assert (job, process_handle) == (404, 303)
        assert events[-1] == "launch" and child.stdin.getvalue() == b""
        events.append("assign")
        assigned = scenario != "assign-failed"
        return int(assigned)

    def terminate(handle, exit_code):
        assert (handle, exit_code) == (404, 1)
        if scenario == "root-first":
            assert child.poll() == 0 and "wait" in events
        events.append("terminate")
        return int(scenario != "terminate-failed")

    def query(handle, info, buf, size, returned):
        assert (handle, info, size, returned) == (404, 1, 48, None)
        assert ctypes.sizeof(probe.JobBasicAccounting) == 48
        assert "terminate" in events
        if scenario == "interrupt-query":
            events.append("interrupt-query")
            raise KeyboardInterrupt
        if scenario == "query-failed":
            events.append("query-failed")
            return 0
        active = next(remaining)
        ctypes.cast(buf, ctypes.POINTER(probe.JobBasicAccounting)).contents.ActiveProcesses = active
        events.append(f"active={active}")
        return 1

    def close(handle):
        assert handle == 404
        events.append("close-job")
        if scenario == "interrupt-close":
            raise KeyboardInterrupt
        return int(scenario != "close-failed")

    def interrupt_sleep(_seconds):
        assert events[-1] == "active=2"
        events.append("interrupt-sleep")
        raise KeyboardInterrupt

    kernel.CreateJobObjectW.side_effect = create
    kernel.SetInformationJobObject.side_effect = configure
    kernel.AssignProcessToJobObject.side_effect = assign
    kernel.TerminateJobObject.side_effect = terminate
    kernel.QueryInformationJobObject.side_effect = query
    kernel.CloseHandle.side_effect = close

    def compile_model(_crate, workspace, _toolchain, build_tree):
        nonlocal build_code
        with (workspace / "build.log").open("xb") as log:
            log.write(b"owned modeled build output\n")
            build_code = probe.run_windows_build(argv, workspace, log, build_tree,
                                                 job_factory=lambda: probe.WindowsBuildJob(kernel))
        if build_code:
            raise probe.StageRejected("build", {"consumer_exit": build_code, "reason": "cargo_nonzero"})
        raise probe.Unavailable("exactly_one_own_consumer_required")

    cleanup_failed = (scenario.startswith("interrupt-")
                      or scenario in {"assign-failed", "terminate-failed", "query-failed",
                                      "active-timeout", "close-failed"})
    expected = {"timeout": "TimeoutExpired", "wait-exception": "RuntimeError",
                "nonzero": "build_cargo_nonzero"}.get(scenario, "exactly_one_own_consumer_required")
    if cleanup_failed:
        expected = "build_tree_cleanup_unconfirmed"
    remove = probe.shutil.rmtree

    def remove_after_accounting(path):
        assert events.index("active=0") < events.index("close-process")
        events.append("remove-private")
        remove(path)

    with ExitStack() as patches:
        for target, key, value in (
            (probe.platform, "system", lambda: "Windows"),
            (probe.platform, "machine", lambda: "ARM64"),
            (probe.platform, "version", lambda: "10.0.22621"),
            (probe, "compile_own", compile_model),
            (probe, "BUILD_CLEANUP_TIMEOUT_SECONDS", 0 if scenario == "active-timeout" else 5),
            (probe.subprocess, "Popen", launch),
            (probe.shutil, "rmtree", remove_after_accounting),
        ):
            patches.enter_context(patch.object(target, key, value))
        if scenario == "interrupt-sleep":
            patches.enter_context(patch.object(probe.time, "sleep", interrupt_sleep))
        exit_code = probe.hosted(crate, private, evidence, "1.85.0")

    assert exit_code == (7 if scenario == "nonzero" else 2)
    receipt = json.loads((evidence / "windows-witness-hosted.json").read_bytes())
    assert receipt["stop_reason"] == expected and receipt["shell_exit"] == exit_code
    assert private.exists() is cleanup_failed and ("remove-private" in events) is not cleanup_failed
    assert events.index("terminate") < events.index("close-job") < events.index("reap")
    assert events.index("reap") < events.index("close-process")
    if scenario == "root-first":
        assert events.index("active=2") < events.index("active=0")
    if scenario.startswith("interrupt-"):
        point = {"interrupt-close": "close-job", "interrupt-reap": "reap"}.get(scenario, scenario)
        assert point in events
        assert (private / "build.log").read_bytes() == b"owned modeled build output\n"
    if scenario == "assign-failed":
        assert "command" not in events and "kill-unassigned" in events
    else:
        assert events.index("assign") < events.index("command") < events.index("terminate")
    if scenario in ("normal", "root-first"):
        assert build_code == 0
    if cleanup_failed:
        # The model has no real Windows processes. The retained directory was observed above.
        remove(private)
    (evidence / "exit-windows-witness.json").write_text(json.dumps({
        "stage": "windows-witness", "exit": exit_code,
    }))
    return {"case": f"windows-job-{scenario}", "driver_exit": exit_code, "build_exit": build_code,
            "reason": expected, "retained_when_unconfirmed": cleanup_failed, "events": events}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--case")
    parser.add_argument("--consumer")
    args = parser.parse_args()
    path = args.probe.resolve()
    probe = load(path, "probe")
    here = Path(__file__).resolve()
    if args.consumer:
        return consumer(probe, args.consumer, args.case)
    if args.case:
        return fixture(probe, here, args.output, args.case)
    assert all(probe.strict_exit_code(value) is None for value in (True, False, "7", 7.0))
    args.output.mkdir(exist_ok=True)
    assert not list(args.output.iterdir())
    cases = {"ok": 0, "directory-read-blocked": 0, "seven": 7, "missing-pass": 2,
             "wide-256": 86, "wide-windows": 86, "signal": 86,
             "bool-true": 2, "bool-false": 2, "held-wide": 86, "held-pipe-wide": 86, "recover-wide": 86,
             "entry-error": 2, "write-error": 2, "duplicate": 0, "foreign-operation": 0,
             "wrong-then-correct": 0, "wrong-platform": 2, "existing-private": 2,
             "build-timeout": 2, "build-root-first": 2, "build-invalid-package": 2,
             "cleanup-error": 2, "probe-not-started": 7,
             **dict.fromkeys(NEGATIVES, 7)}
    results = [bash_case(path, here, args.output / name, name, status) for name, status in cases.items()]
    results.extend(windows_job_control(probe, args.output / f"windows-job-{scenario}", scenario)
                   for scenario in ("normal", "nonzero", "root-first", "timeout", "wait-exception",
                                    "assign-failed", "terminate-failed", "query-failed",
                                    "active-timeout", "close-failed", "interrupt-sleep",
                                    "interrupt-query", "interrupt-close", "interrupt-reap"))
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
