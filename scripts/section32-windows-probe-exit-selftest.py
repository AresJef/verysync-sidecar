#!/usr/bin/env python3
"""Exercise hosted exit handling through isolated children and Bash."""
import argparse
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


def run(probe, root, code, printed, calibration_exit=0):
    root.mkdir()
    executable = root / "owned.exe"
    executable.write_bytes(b"test double")
    entries = []

    def observe(args, log, environment, timeout):
        calibrating = "calibration" in args
        test_name = probe.CALIBRATION if calibrating else printed
        raw_exit = calibration_exit if calibrating else code
        child_code = raw_exit if 0 <= raw_exit <= 255 else 0
        prefix = "SECTION32_CDB_CONSUMER_START\nEvaluate expression: 42 = 00000000\x600000002a\n"
        suffix = "\nSECTION32_CDB_PROCESS_EXIT\nLast event: 2a.1: Exit process 0:2a, code 0\n"
        output = f"test {test_name} ... ok\ntest result: ok. 1 passed; 0 failed;"
        argv = [sys.executable, "-c", "import sys; print(sys.argv[1]); sys.exit(int(sys.argv[2]))",
                prefix + output + suffix if calibrating else output, str(child_code)]
        observation = real_observe(argv, log, environment, timeout)
        # Inject raw Windows statuses at the observation boundary when a local
        # child cannot return the same integer through POSIX process status.
        if raw_exit != child_code:
            assert observation["tool_exit"] == child_code
            observation["tool_exit"] = raw_exit
        return observation

    def downstream(*_):
        entries.append(True)
        return {"held_test_reported_success": True, "local_values": {"same_operation_and_holder_confirmed": True}}

    real_observe = probe.run_logged
    with (patch.object(probe.platform, "system", return_value="Windows"),
          patch.object(probe.platform, "machine", return_value="ARM64"),
          patch.object(probe, "compile_own", return_value=(executable, root)),
          patch.object(probe, "pe_metadata", return_value=probe.ARM64),
          patch.object(probe, "find_cdb", return_value=executable),
          patch.object(probe, "matching_symbols", return_value=(executable, {})),
          patch.object(probe, "debugger_args", return_value=["calibration"]),
          patch.object(probe, "calibration_values", return_value=[]),
          patch.object(probe, "run_logged", side_effect=observe),
          patch.object(probe, "survey_held", side_effect=downstream)):
        actual = probe.hosted(executable, root / "observation", root / "evidence", "1.85.0")
    return actual, len(entries)


def receipt(root):
    return json.loads((root / "evidence/windows-witness-hosted.json").read_text())


def frozen_case(probe, root, expected, code, printed):
    actual, downstream = run(probe, root, code, printed)
    result = receipt(root)
    return {"requested_case": expected, "exit": actual, "downstream_entries": downstream,
            "status": result.get("ordinary"), "reason": result.get("stop_reason"),
            "ordinary_process_exit": result["ordinary_observer"]["tool_exit"]}


def bash_case(probe_path, root, code, printed, calibration_exit):
    child = (
        "import json, runpy, sys; from pathlib import Path; "
        "test = runpy.run_path(sys.argv[1]); probe = test['load_probe'](Path(sys.argv[2])); "
        "status, downstream = test['run'](probe, Path(sys.argv[3]), int(sys.argv[4]), "
        "sys.argv[5], int(sys.argv[6])); "
        "print(json.dumps([status, downstream])); raise SystemExit(status)"
    )
    shell = r'''
root=$1
shift
code=0
"$@" || code=$?
printf '{"stage":"windows-witness","exit":%d}\n' "$code" >"$root/evidence/exit-windows-witness.json" || exit 1
exit "$code"
'''
    completed = subprocess.run(
        ["/bin/bash", "-c", shell, "witness", str(root), sys.executable, "-B", "-c", child,
         str(Path(__file__).resolve()), str(probe_path), str(root), str(code), printed, str(calibration_exit)],
        capture_output=True, text=True, timeout=30,
    )
    assert completed.stdout, completed.stderr
    driver_exit, downstream = json.loads(completed.stdout)
    phase = "calibration" if calibration_exit else "ordinary"
    result = receipt(root)
    outcome = result[f"{phase}_outcome"]
    assert outcome["tool_exit"] == result[f"{phase}_observer"]["tool_exit"]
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
    print(json.dumps(rows, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
