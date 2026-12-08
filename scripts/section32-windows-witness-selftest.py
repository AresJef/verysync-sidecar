#!/usr/bin/env python3
"""Drive the live release coordinator with separate, owned local processes."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
from uuid import UUID

HERE = Path(__file__).resolve().parent
witness = importlib.util.module_from_spec(spec := importlib.util.spec_from_file_location(
    "live_witness", HERE / "section32-windows-witness-live.py"))
spec.loader.exec_module(witness)



def native_parser_controls(root):
    root.mkdir()
    spec = importlib.util.spec_from_file_location("probe", HERE / "section32-windows-witness-probe.py")
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    guid = UUID("00112233-4455-6677-8899-aabbccddeeff")
    machine = probe.ARM64
    size = 4096
    name = "owned-fixture.pdb"
    # Minimal synthetic PE and MSF records exercise the readers, not a
    # platform compile or a debugger attached to an executable.
    pe = bytearray(size)
    pe[:2] = b"MZ"
    struct.pack_into("<I", pe, 60, 128)
    pe[128:132] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, 132, machine, 1, 0, 0, 0, 240, 0x2)
    opt = 152
    struct.pack_into("<H", pe, opt, 0x20B)
    struct.pack_into("<I", pe, opt + 108, 16)
    struct.pack_into("<II", pe, opt + 112 + 6 * 8, 0x1000, 28)
    struct.pack_into("<III", pe, opt + 240 + 12, 0x1000, 1024, 512)
    codeview = b"RSDS" + guid.bytes_le + struct.pack("<I", 1) + name.encode() + b"\0"
    struct.pack_into("<IIII", pe, 512 + 12, 2, len(codeview), 0x1040, 576)
    pe[576:576+len(codeview)] = codeview
    exe = root / "owned-fixture.exe"
    exe.write_bytes(pe)
    pdb_bytes = bytearray(512 * 6)
    pdb_bytes[:32] = probe.MSF7_MAGIC
    struct.pack_into("<6I", pdb_bytes, 32, 512, 1, 6, 16, 0, 2)
    struct.pack_into("<I", pdb_bytes, 1024, 3)
    struct.pack_into("<4I", pdb_bytes, 1536, 2, 0xFFFFFFFF, 28, 4)
    struct.pack_into("<III", pdb_bytes, 2048, 20000404, 0, 1)
    pdb_bytes[2060:2076] = guid.bytes_le
    pdb = root / name
    pdb.write_bytes(pdb_bytes)
    assert probe.matching_symbols(exe)[1]["pdb_guid"] == str(guid)
    assert probe.matching_symbols(exe)[1]["pdb_age"] == 1
    struct.pack_into("<I", pdb_bytes, 2056, 2)
    pdb.write_bytes(pdb_bytes)
    try:
        probe.matching_symbols(exe)
    except probe.Unavailable as error:
        assert str(error) == "pdb_guid_or_age_mismatch"
    else:
        raise AssertionError("a mismatched PDB was accepted")
    struct.pack_into("<I", pdb_bytes, 2056, 1)
    pdb.write_bytes(pdb_bytes)

    values = (f"{probe.CAL_MARK}\nuint sample_id = 0n1\nint os_code = 0n32\nbool rollback_complete = true\n"
              f"{probe.CAL_MARK}\nuint sample_id = 0n2\nint os_code = 0n2\nbool rollback_complete = false\n")
    private_log = root / "synthetic-observer-console.log"
    child_source = "import sys,time; print(sys.argv[1],flush=True); time.sleep(0.05)"
    captured = probe.run_logged([sys.executable, "-c", child_source, values], private_log,
                                dict(os.environ), 2)
    assert captured["tool_exit"] == 0
    assert [row["marker"] for row in captured["observed_breakpoints"]] == [probe.CAL_MARK] * 2
    assert probe.calibration_values(private_log.read_text()) == [
        {"sample_id": 1, "os_code": 32, "rollback_complete": True},
        {"sample_id": 2, "os_code": 2, "rollback_complete": False}]
    negative = {}
    for name, data in {
        "marker_only": probe.CAL_MARK + "\n",
        "wrong_first_error": values.replace("0n32", "0n5"),
        "rollback_value_inverted": values.replace("rollback_complete = true", "rollback_complete = false"),
    }.items():
        try:
            probe.calibration_values(data)
        except probe.Unavailable as error:
            negative[name] = str(error)
        else:
            raise AssertionError("incorrect synthetic debugger frame was accepted")
    return {"synthetic_only": True, "pdb_age_mismatch_rejected": True, "matched_pdb_reader": True,
            "separate_console_process_exit": captured["tool_exit"], "observed_stream_markers": 2,
            "rejected_calibration_frames": negative}

def main(out):
    out.mkdir(exist_ok=True)
    assert not list(out.iterdir())
    started = {"event": "start", "handle_held": True, "source_sha256": witness.contract.SAMPLE}
    error = {"event": "registration_failed", "sdk_variant": "LocalIo", "stage": witness.contract.REGISTER,
             "os_code": 32, "attempt": 1, "handle_held": True, "staging_id": "first-stage"}
    rollback = {"event": "rollback_complete", "staging_id": "first-stage", "attempt": 1,
                "owned_staging_removed": True, "handle_held": True, "sentinel_preserved": True,
                "target_published": False, "sdk_body_attempts": 0, "service_body_arrivals": 0}
    good = [started, error, rollback]
    cases = {
        "ordinary_baseline": ("ordinary", good, "complete", 0),
        "recover": ("recover", good, "complete", 1),
        "held": ("held", good, "complete", 0),
        "duplicate_after_release": ("recover", good + [rollback], "complete", 1),
        "missing_rollback": ("recover", good[:2], "complete", 0),
        "release_before_error": ("recover", [started, {"event": "handle_released"}, error, rollback], "complete", 0),
        "foreign_operation": ("recover", [started, error, {**rollback, "foreign": "operation"}], "complete", 0),
        "foreign_handle": ("recover", [started, error, {**rollback, "foreign": "handle"}], "complete", 0),
        "foreign_process": ("recover", [started, error, {**rollback, "foreign": "pid"}], "complete", 0),
        "adjacent_staging": ("recover", [started, error, {**rollback, "staging_id": "other-stage"}], "complete", 0),
        "rollback_incomplete": ("recover", [started, error, {**rollback, "owned_staging_removed": False}], "complete", 0),
        "wrong_error": ("recover", [started, {**error, "os_code": 5}, rollback], "complete", 0),
        "wrong_stage": ("recover", [started, {**error, "stage": "publish"}, rollback], "complete", 0),
        "body_before_rollback": ("recover", [started, error, {**rollback, "service_body_arrivals": 1}], "complete", 0),
        "only_final_file": ("recover", [{"event": "published", "length": 3, "sha256": witness.contract.SAMPLE}],
                            "complete", 0),
        "observer_exited": ("recover", good[:2], "exit", 0),
        "deadline": ("recover", good[:2], "wait", 0),
        "bad_frame": ("recover", good[:2], "bad_frame", 0),
    }
    results = {}
    for name, (case, frames, termination, release_count) in cases.items():
        directory = out / name
        receipt = witness.synthetic_case(directory, name, case, copy.deepcopy(frames), termination)
        assert receipt["recovery_count"] == release_count, (name, receipt)
        assert receipt["failed_hold_until_cleanup"] is (case != "ordinary" and release_count == 0), (name, receipt)
        assert receipt["holder_exited"] and receipt["source_exited"] and receipt["cleanup_released"], (name, receipt)
        results[name] = {key: receipt[key] for key in (
            "recovery_count", "last_proved", "decision", "failed_hold_until_cleanup",
            "holder_exited", "source_exited", "cleanup_released")}
    calibration = native_parser_controls(out / "native-parser-synthetic")
    (out / "summary.json").write_text(json.dumps({"coordinator": results, "calibration": calibration},
                                                 sort_keys=True, indent=2) + "\n")
    print(f"{len(results)} live local coordinator cases and the synthetic PE/PDB and console controls passed.")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
