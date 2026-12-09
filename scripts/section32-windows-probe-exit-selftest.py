#!/usr/bin/env python3
"""Exercise hosted exit handling through isolated children and Bash."""
import argparse
from contextlib import ExitStack
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch


def load_probe(path):
    spec = importlib.util.spec_from_file_location("probe", path)
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    return probe


HELD_FAILURES = {
    "held-wide-then-pipe-error": (512, OSError, None),
    "held-success-then-pipe-error": (0, OSError, None),
    "held-wide-then-runtime-error": (512, RuntimeError, None),
    "held-success-then-runtime-error": (0, RuntimeError, None),
    "held-wide-cleanup-runtime-error": (512, None, RuntimeError),
}


def held_with_pipe_error(probe, survey, args, probe_error, cleanup_error):
    holder = """
import json, os, sys

handle = sys.argv[1]
print(json.dumps({"owner_pid": os.getpid(), "owner_birth_filetime": 1,
                  "handle": handle, "status": "holding", "source": "win32_directory"}), flush=True)
request = json.loads(sys.stdin.readline())
if request == {"command": "probe", "handle": handle}:
    print(json.dumps({"handle": handle, "still_held": True}), flush=True)
    request = json.loads(sys.stdin.readline())
assert request == {"command": "cleanup", "handle": handle}
print(json.dumps({"handle": handle, "cleanup_released": True}), flush=True)
"""
    popen = subprocess.Popen
    pipewrite = probe.live.pipewrite
    read_frame = probe.live.Stream.next
    wait_owned = probe.live.wait_owned
    children = []
    cleanup_sent = False

    def launch(argv, **kwargs):
        child = popen([sys.executable, "-B", "-c", holder, argv[-2]], **kwargs)
        children.append(child)
        return child

    def send_frame(stream, request):
        nonlocal cleanup_sent
        if request["command"] == "probe" and probe_error:
            raise probe_error(str(args[-1] / "synthetic-pipe"))
        pipewrite(stream, request)
        cleanup_sent = request["command"] == "cleanup"

    def receive_frame(reader, timeout):
        if cleanup_sent and cleanup_error:
            raise cleanup_error(str(args[-1] / "synthetic-cleanup"))
        return read_frame(reader, timeout)

    with (patch.object(subprocess, "Popen", side_effect=launch),
          patch.object(probe.live, "pipewrite", side_effect=send_frame),
          patch.object(probe.live.Stream, "next", receive_frame),
          patch.object(probe.live, "wait_owned", wraps=wait_owned) as wait):
        try:
            report = survey(*args)
            wait.assert_called_once_with(children[0])
            assert children[0].returncode == 0
            return report
        finally:
            # Keep a failed test from leaving its own fixture child behind.
            for child in children:
                if child.returncode is None:
                    wait_owned(child)


def run(probe, root, code, printed, calibration_exit=0, scenario=None):
    root.mkdir()
    executable = root / "owned.exe"
    executable.write_bytes(b"test double")
    entries = []

    evidence = root / "evidence"
    if scenario == "receipt-is-directory":
        (evidence / "windows-witness-hosted.json").mkdir(parents=True)

    def observe(args, log, environment, timeout):
        if scenario == "unhandled-runtime-error":
            raise RuntimeError(str(root / "private-observer"))
        phase = args[0]
        if phase == "held":
            test_name = probe.HELD
            raw_exit, _, _ = HELD_FAILURES[scenario]
        elif phase == "calibration":
            test_name = probe.CALIBRATION
            raw_exit = calibration_exit
        else:
            test_name = printed
            raw_exit = code
        child_code = raw_exit if type(raw_exit) is int and 0 <= raw_exit <= 255 else 0
        prefix = "SECTION32_CDB_CONSUMER_START\nEvaluate expression: 42 = 00000000\x600000002a\n"
        suffix = "\nSECTION32_CDB_PROCESS_EXIT\nLast event: 2a.1: Exit process 0:2a, code 0\n"
        output = f"test {test_name} ... ok\ntest result: ok. 1 passed; 0 failed;"
        if phase in ("calibration", "held"):
            output = prefix + output + suffix
        if phase == "held":
            # The holder is the real child for this fixture. Supply a synthetic debugger log.
            log.write_text(output)
            return {"tool_exit": raw_exit, "observed_breakpoints": []}
        argv = [sys.executable, "-c", "import sys; print(sys.argv[1]); sys.exit(int(sys.argv[2]))",
                output, str(child_code)]
        observation = real_observe(argv, log, environment, timeout)
        # Inject raw Windows statuses at the observation boundary when a local
        # child cannot return the same integer through POSIX process status.
        if type(raw_exit) is not int or raw_exit != child_code:
            assert observation["tool_exit"] == child_code
            observation["tool_exit"] = raw_exit
        return observation

    real_survey = probe.survey_held

    def downstream(*args):
        entries.append(True)
        if scenario in HELD_FAILURES:
            _, probe_error, cleanup_error = HELD_FAILURES[scenario]
            return held_with_pipe_error(probe, real_survey, args, probe_error, cleanup_error)
        return {"held_test_reported_success": True, "local_values": {"same_operation_and_holder_confirmed": True}}

    real_observe = probe.run_logged
    with (ExitStack() as stack,
          patch.object(probe.platform, "system", return_value="Windows"),
          patch.object(probe.platform, "machine", return_value="ARM64"),
          patch.object(probe, "compile_own", return_value=(executable, root)),
          patch.object(probe, "pe_metadata", return_value=probe.ARM64),
          patch.object(probe, "find_cdb", return_value=executable),
          patch.object(probe, "matching_symbols", return_value=(executable, {})),
          patch.object(probe, "debugger_args", side_effect=lambda *args: [args[-1]]),
          patch.object(probe, "calibration_values", return_value=[]),
          patch.object(probe, "run_logged", side_effect=observe),
          patch.object(probe, "survey_held", side_effect=downstream)):
        if scenario == "bool-consumer-masks-valid-tool":
            stack.enter_context(patch.object(probe, "debugger_consumer_exit", return_value=True))
        actual = probe.hosted(executable, root / "observation", evidence, "1.85.0")
    return actual, len(entries)


def receipt(root):
    return json.loads((root / "evidence/windows-witness-hosted.json").read_text())


def frozen_case(probe, root, expected, code, printed):
    actual, downstream = run(probe, root, code, printed)
    result = receipt(root)
    return {"requested_case": expected, "exit": actual, "downstream_entries": downstream,
            "status": result.get("ordinary"), "reason": result.get("stop_reason"),
            "ordinary_process_exit": result["ordinary_observer"]["tool_exit"]}


BASH = r'''
root=$1
shift
code=0
"$@" || code=$?
if [ -d "$root/evidence" ]; then
    printf '{"stage":"windows-witness","exit":%d}\n' "$code" >"$root/evidence/exit-windows-witness.json" || exit 1
fi
exit "$code"
'''


def run_bash(root, *argv):
    return subprocess.run(
        ["/bin/bash", "-c", BASH, "witness", str(root), *argv],
        capture_output=True, text=True, timeout=30,
    )


def run_fixture(probe_path, root, code, printed, calibration_exit, scenario=None):
    child = (
        "import json, runpy, sys; from pathlib import Path; "
        "test = runpy.run_path(sys.argv[1]); probe = test['load_probe'](Path(sys.argv[2])); "
        "status, downstream = test['run'](probe, Path(sys.argv[3]), *json.loads(sys.argv[4])); "
        "print(json.dumps([status, downstream])); raise SystemExit(status)"
    )
    return run_bash(
        root, sys.executable, "-B", "-c", child, str(Path(__file__).resolve()), str(probe_path), str(root),
        json.dumps([code, printed, calibration_exit, scenario]),
    )


def bash_case(probe_path, root, code, printed, calibration_exit, scenario=None):
    completed = run_fixture(probe_path, root, code, printed, calibration_exit, scenario)
    assert completed.stdout, completed.stderr
    driver_exit, downstream = json.loads(completed.stdout)
    phase = "calibration" if calibration_exit else "ordinary"
    result = receipt(root)
    outcome = result[f"{phase}_outcome"]
    assert outcome["tool_exit"] == result[f"{phase}_observer"]["tool_exit"]
    for value in (outcome["tool_exit"], outcome["consumer_exit"], result["raw_failure_exit"],
                  result[f"{phase}_observer"]["tool_exit"]):
        assert value is None or type(value) is int, result
    exit_receipt = json.loads((root / "evidence/exit-windows-witness.json").read_text())
    assert exit_receipt == {"stage": "windows-witness", "exit": completed.returncode}
    assert driver_exit == completed.returncode == result["shell_exit"]
    if calibration_exit:
        assert result["calibration"] == "failed"
        assert result["ordinary"] == result["held"] == "not_run"
    return {"requested_case": root.name, "exit": driver_exit, "bash_exit": exit_receipt["exit"],
            "downstream_entries": downstream, "tool_exit": outcome["tool_exit"],
            "consumer_exit": outcome["consumer_exit"], "raw_failure_exit": result["raw_failure_exit"],
            "shell_exit_mapped": result["shell_exit_mapped"], "reason": result.get("stop_reason"),
            "status": result["ordinary"], "held": result["held"],
            "ordinary_process_exit": result.get("ordinary_observer", {}).get("tool_exit")}


def failure_controls(probe, probe_path, output):
    rows = []
    for name, ordinary, calibration, expected in (
        ("bool-true-observer", 0, True, (None, 0, None, 2)),
        ("bool-consumer-masks-valid-tool", 0, 7, (7, None, 7, 7)),
        ("bool-false-ordinary", False, 0, (None, None, None, 2)),
    ):
        row = bash_case(probe_path, output / name, ordinary, probe.BASELINE, calibration, name)
        assert (row["tool_exit"], row["consumer_exit"], row["raw_failure_exit"], row["exit"]) == expected, row
        assert row["downstream_entries"] == 0 and row["shell_exit_mapped"] is False, row
        rows.append(row)

    for name, (raw, probe_error, cleanup_error) in HELD_FAILURES.items():
        expected = 86 if raw else 2
        held_stop = probe_error.__name__ if probe_error else None
        cleanup_issue = cleanup_error.__name__ if cleanup_error else None
        root = output / name
        completed = run_fixture(probe_path, root, 0, probe.BASELINE, 0, name)
        assert completed.stdout, completed.stderr
        driver_exit, downstream = json.loads(completed.stdout)
        result = receipt(root)
        assert "held_survey" in result, result
        held = result["held_survey"]
        assert driver_exit == completed.returncode == result["shell_exit"] == expected, result
        assert downstream == 1 and result["held"] == "held_survey_incomplete", result
        assert held["tool_exit"] == held["held_outcome"]["tool_exit"] == raw, held
        assert held["held_outcome"]["consumer_exit"] == 0 and held.get("stop_reason") == held_stop, held
        assert held.get("cleanup_issue") == cleanup_issue, held
        assert held["local_values"]["source_hits"] == [], held
        assert held["cleanup_release_confirmed"] is (cleanup_error is None) and held["holder_exit"] == 0, held
        assert result["raw_failure_exit"] == (raw or None) and result["shell_exit_mapped"] is bool(raw), result
        assert result["stop_reason"] == ("held_observer_exit_nonzero" if raw else held_stop), result
        assert str(root) not in json.dumps(result) + completed.stderr, completed.stderr
        rows.append({"requested_case": name, "exit": driver_exit, "bash_exit": completed.returncode,
                     "downstream_entries": downstream, "tool_exit": raw, "consumer_exit": 0,
                     "raw_failure_exit": result["raw_failure_exit"], "shell_exit_mapped": bool(raw),
                     "held": result["held"], "held_stop_reason": held_stop, "cleanup_issue": cleanup_issue,
                     "cleanup_release_confirmed": held["cleanup_release_confirmed"], "holder_exit": held["holder_exit"],
                     "reason": result["stop_reason"]})

    for name in ("direct-evidence-is-file", "receipt-is-directory", "unhandled-runtime-error"):
        root = output / name
        if name == "direct-evidence-is-file":
            root.mkdir()
            (root / "evidence").touch()
            completed = run_bash(root, sys.executable, "-B", str(probe_path),
                                 str(root / "unused.crate"), str(root / "observation"), str(root / "evidence"), "1.85.0")
            driver_exit, downstream = None, 0
        else:
            completed = run_fixture(probe_path, root, 0, probe.BASELINE, 0, name)
            assert completed.stdout, completed.stderr
            driver_exit, downstream = json.loads(completed.stdout)
            assert driver_exit == 2
        assert completed.returncode == 2, completed.stderr
        assert "Traceback" not in completed.stderr and str(root) not in completed.stderr, completed.stderr
        recorded = (root / "evidence/windows-witness-hosted.json").is_file()
        assert recorded is (name == "unhandled-runtime-error")
        if name == "receipt-is-directory":
            assert downstream == 1 and (root / "evidence/windows-witness-hosted.json").is_dir()
            # The success fixture reaches the write before the receipt error decides the exit.
            assert completed.stderr.splitlines() == [
                "Section 32 Windows witness could not write its receipt: IsADirectoryError."
            ], completed.stderr
        if recorded:
            result = receipt(root)
            assert result["shell_exit"] == completed.returncode
            assert result["raw_failure_exit"] is None and result["shell_exit_mapped"] is False
            assert result["stop_reason"] == "RuntimeError"
        rows.append({"requested_case": name, "exit": driver_exit, "bash_exit": completed.returncode,
                     "downstream_entries": downstream, "receipt_written": recorded})

    for invalid in (None, False, True, 0, "7", 7.0):
        assert probe.shell_failure_exit(invalid) == (2, False), invalid
    rejection = probe.StageRejected("held", {"reason": "observer_exit_nonzero", "tool_exit": 7,
                                             "consumer_exit": True})
    assert rejection.raw_failure_exit == 7
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--frozen", action="store_true")
    args = parser.parse_args()
    probe = load_probe(args.probe)
    args.output.mkdir(exist_ok=True)
    cases = [
        ("pass_exit_zero", 0, probe.BASELINE),
        ("pass_exit_seven", 7, probe.BASELINE),
        ("missing_expected_assertion", 0, probe.CALIBRATION),
    ]
    if args.frozen:
        rows = [frozen_case(probe, args.output / name, name, code, printed) for name, code, printed in cases]
        assert rows[1]["ordinary_process_exit"] == 7 and rows[1]["downstream_entries"] == 1
        assert rows[2]["ordinary_process_exit"] == 0 and rows[2]["downstream_entries"] == 1
    else:
        rows = []
        for (name, code, printed), (status, downstream, reason) in zip(cases, [
            (0, 1, None),
            (7, 0, "ordinary_consumer_exit_nonzero"),
            (2, 0, "ordinary_expected_test_pass_missing"),
        ]):
            row = bash_case(args.probe, args.output / name, code, printed, 0)
            assert row["tool_exit"] == row["consumer_exit"] == code, row
            assert row["raw_failure_exit"] == (code or None) and row["shell_exit_mapped"] is False, row
            assert (row["exit"], row["downstream_entries"], row["reason"]) == (status, downstream, reason), row
            rows.append(row)
        for raw, status in [(7, 7), (256, 86), (2147942430, 86), (-9, 86)]:
            row = bash_case(args.probe, args.output / f"calibration_observer_exit_{raw}", 0, probe.BASELINE, raw)
            assert (row["tool_exit"], row["consumer_exit"], row["raw_failure_exit"]) == (raw, 0, raw), row
            assert row["shell_exit_mapped"] is (raw != status), row
            assert (row["exit"], row["downstream_entries"]) == (status, 0), row
            assert row["reason"] == "calibration_observer_exit_nonzero", row
            rows.append(row)
        for raw in (256, 2147942430):
            row = bash_case(args.probe, args.output / f"ordinary_consumer_exit_{raw}", raw, probe.BASELINE, 0)
            assert row["tool_exit"] == row["consumer_exit"] == row["raw_failure_exit"] == raw, row
            assert row["shell_exit_mapped"] is True and row["held"] == "not_run", row
            assert (row["exit"], row["downstream_entries"]) == (86, 0), row
            assert row["reason"] == "ordinary_consumer_exit_nonzero", row
            rows.append(row)
        rows.extend(failure_controls(probe, args.probe, args.output))
    print(json.dumps(rows, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
