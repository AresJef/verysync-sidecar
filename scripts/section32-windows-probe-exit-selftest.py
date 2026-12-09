#!/usr/bin/env python3
"""Exercise the hosted witness with real Bash, pipes, sockets and owned fixtures."""
import argparse
from contextlib import ExitStack
import importlib.util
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
from unittest.mock import patch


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
    "wrong-operation-first": {"operation_id": 101},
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
                  "write-error", "cleanup-error", *NEGATIVES}


def emit_fixture_receipts(probe, stage, frame):
    _, label, _, extra = probe.STAGES[stage]
    evidence = Path(os.environ["SECTION32_DOWNLOAD_RECEIPTS"])
    body = int(stage != "held")
    start = {"kind": "download_start", "operation": label, "phase": "controlled",
             "file": "item", "unix_ns": 1, "budget_ms": 8000}
    terminal = {**start, "kind": "download_end", "elapsed_ms": 2, "remaining_ms": 7998,
                "source_digest_ready": True, "outer_error": None, "initial_error": None,
                "error": None, "cleanup_error": None, "sdk_body_attempts": body,
                "service_body_arrivals": body, "service_responses": [], "client_body_observation": None,
                "modifying_reply": None, "staged_bytes": 3 * body, "staging_retained": False,
                "published": bool(body), "completion": None,
                "sdk_diagnostics": {"operation_id": 1}, "sentinel_preserved": True,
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
                  "first_staging_id": frame["staging_id"] if body else "0" * 32,
                  "first_failure_sequence": frame["sequence"] if body else 3,
                  "failed_attempts": 1, "sdk_body_attempts": body, "service_body_arrivals": body,
                  "published": bool(body), "sentinel_preserved": True, "files_remaining": 1 + body}
        if body:
            detail.update(final_staging_id="b" * 32, ready_sequence=4, ready_attempt=2,
                          all_failed_rolled_back=True, recovery_signal_sent=True, recovery_released=True,
                          output_bytes=3, output_sha256=probe.DATA_SHA256)
        else:
            detail.update(initial_registration_observed=True, same_operation_rollback_observed=True,
                          first_os_code=32, external_holder=True, synthetic_target="out",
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
                 "pid": os.getpid(), "birth_filetime": 1234, "operation_id": 100,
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
                assert exchange(frame | {"operation_id": 101}) == {"recovery_released": False}
            answer = exchange(frame)
            assert answer["recovery_released"] is True and answer["closed_ns"] < answer["deadline_ns"]
            if case == "duplicate":
                assert exchange(frame) == {"recovery_released": False}
            if case == "foreign-operation":
                assert exchange(frame | {"operation_id": 101}) == {"recovery_released": False}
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
    if case == "build-timeout":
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
    terminated_descendant = None
    durable = False
    fsync = os.fsync

    def start(argv, **kwargs):
        if argv[0] == "cargo":
            argv = [sys.executable, "-B", "-c",
                    "import subprocess,sys,time; "
                    "child=subprocess.Popen([sys.executable,'-B','-c','import time; time.sleep(60)']); "
                    "print(child.pid,flush=True); time.sleep(60)"]
        elif "--win32-fixture" in argv:
            argv = [sys.executable, "-B", "-c", HOLDER, probe.live.__file__, argv[-3], argv[-2]]
        elif argv[0] == str(image):
            stage, = [key for key, value in probe.STAGES.items() if value[0] == argv[1]]
            argv = [sys.executable, "-B", str(script), str(Path(probe.__file__)), str(root),
                    "--consumer", stage, "--case", case]
        child = popen(argv, **kwargs)
        children.append(child)
        return child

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
        descendant = int((private / "build.log").read_text().strip())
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
            (probe, "compile_own", compile_own if case == "build-timeout" else lambda *_: image),
            (probe, "BUILD_TIMEOUT_SECONDS", 1),
            (probe, "stop_build_tree", check_build_cleanup),
            (probe.subprocess, "Popen", start),
            (probe, "launch_test", exit_override),
            (probe, "consumer_birth_filetime", lambda process: 1234),
            (probe, "RECOVERY_OPERATION_ID", 100),
            (probe.shutil, "rmtree", remove_private),
            (probe.os, "fsync", check_disk),
            (probe.Holder, "command", observe_command),
            (probe.RecoveryGate, "accept", accept_frame),
        ):
            patches.enter_context(patch.object(target, key, value))
        code = probe.hosted(crate, private, evidence, "1.85.0")
    assert all(child.poll() is not None for child in children)
    if case == "existing-private":
        assert sorted(path.name for path in private.iterdir()) == ["external-sentinel"]
        assert (private / "external-sentinel").read_bytes() == b"keep this existing directory"
    else:
        assert not private.exists()
    if case == "build-timeout":
        assert terminated_descendant is not None
    return code


def bash_case(probe_path, script, root, case, expected):
    root.mkdir()
    if case == "entry-error":
        (root / "evidence").touch()
        argv = [sys.executable, "-B", str(probe_path), str(root / "fixture.crate"),
                str(root / "private"), str(root / "evidence"), "1.85.0"]
    else:
        argv = [sys.executable, "-B", str(script), str(probe_path), str(root), "--case", case]
    completed = subprocess.run(
        ["/bin/bash", "-c", '"$@"; code=$?; printf "%s\\n" "$code"; exit "$code"', "self-test", *argv],
        capture_output=True, text=True, timeout=30,
    )
    assert completed.returncode == expected and completed.stdout.strip() == str(expected), completed
    assert str(root) not in completed.stderr and "Traceback" not in completed.stderr, completed
    path = root / "evidence/windows-witness-hosted.json"
    if case in {"entry-error", "write-error"}:
        assert not path.is_file()
        return {"case": case, "bash_exit": expected, "receipt_written": False}
    summary = json.loads(path.read_bytes())
    assert summary["shell_exit"] == expected, summary
    raw = {"wide-256": 256, "wide-windows": 2147942430, "signal": -9, "seven": 7,
           "held-wide": 2147942430, "held-pipe-wide": 512, "recover-wide": 256}
    assert summary["raw_failure_exit"] == (7 if case in NEGATIVES else raw.get(case)), summary
    assert summary["shell_exit_mapped"] is (expected == 86), summary
    (root / "evidence/exit-windows-witness.json").write_text(json.dumps({
        "stage": "windows-witness", "exit": expected,
    }))
    result = {"case": case, "bash_exit": expected, "raw_failure_exit": summary["raw_failure_exit"],
              "states": [summary[stage] for stage in ("ordinary", "held", "recover")]}
    expected_states = ["passed", "passed", "passed"] if expected == 0 else ["failed", "not_run", "not_run"]
    early_failures = {"wrong-platform": "windows_arm64_runner_required",
                      "existing-private": "FileExistsError", "build-timeout": "TimeoutExpired"}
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
    cases = {"ok": 0, "seven": 7, "missing-pass": 2, "wide-256": 86, "wide-windows": 86, "signal": 86,
             "bool-true": 2, "bool-false": 2, "held-wide": 86, "held-pipe-wide": 86, "recover-wide": 86,
             "entry-error": 2, "write-error": 2, "duplicate": 0, "foreign-operation": 0,
             "wrong-then-correct": 0, "wrong-platform": 2, "existing-private": 2,
             "build-timeout": 2, "cleanup-error": 2,
             **dict.fromkeys(NEGATIVES, 7)}
    print(json.dumps([bash_case(path, here, args.output / name, name, status)
                      for name, status in cases.items()], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
