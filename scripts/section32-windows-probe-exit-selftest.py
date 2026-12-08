#!/usr/bin/env python3
"""Exercise the hosted ordinary gate using real, isolated child exits."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch


def run(probe, root, expected, code, printed):
    root.mkdir()
    executable = root / "owned.exe"
    executable.write_bytes(b"test double")
    entries = []

    def observe(args, log, environment, timeout):
        test_name = probe.CALIBRATION if "calibration" in args else printed
        child_code = 0 if "calibration" in args else code
        prefix = "SECTION32_CDB_CONSUMER_START\nEvaluate expression: 42 = 00000000\x600000002a\n"
        suffix = "\nSECTION32_CDB_PROCESS_EXIT\nLast event: 2a.1: Exit process 0:2a, code 0\n"
        output = f"test {test_name} ... ok\ntest result: ok. 1 passed; 0 failed;"
        argv = [sys.executable, "-c", "import sys; print(sys.argv[1]); sys.exit(int(sys.argv[2]))",
                prefix + output + suffix if "calibration" in args else output, str(child_code)]
        return real_observe(argv, log, environment, timeout)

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
        actual = probe.hosted(root / "unused.crate", root / "observation", root / "receipt", "1.85.0")
    result = json.loads((root / "receipt/windows-witness-hosted.json").read_text())
    return {"requested_case": expected, "exit": actual, "downstream_entries": len(entries),
            "status": result.get("ordinary"), "reason": result.get("stop_reason"),
            "ordinary_process_exit": result["ordinary_observer"]["tool_exit"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--frozen", action="store_true")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("probe", args.probe)
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    args.output.mkdir()
    cases = [
        ("pass_exit_zero", 0, probe.BASELINE),
        ("pass_exit_seven", 7, probe.BASELINE),
        ("missing_expected_assertion", 0, probe.CALIBRATION),
    ]
    rows = [run(probe, args.output / name, name, code, printed) for name, code, printed in cases]
    print(json.dumps(rows, indent=2, sort_keys=True))
    expected = [(0, 1), (7, 0), (2, 0)]
    if args.frozen:
        assert rows[1]["ordinary_process_exit"] == 7 and rows[1]["downstream_entries"] == 1
        assert rows[2]["ordinary_process_exit"] == 0 and rows[2]["downstream_entries"] == 1
    else:
        assert [(row["exit"], row["downstream_entries"]) for row in rows] == expected
        assert rows[2]["reason"] == "ordinary_expected_test_pass_missing"


if __name__ == "__main__":
    main()
