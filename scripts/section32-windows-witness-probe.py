#!/usr/bin/env python3
"""Survey an owned Windows fixture under CDB without guessing Rust local values."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PureWindowsPath
import platform
import re
import struct
import subprocess
import sys
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("owned_live", HERE / "section32-windows-witness-live.py")
live = importlib.util.module_from_spec(spec)
spec.loader.exec_module(live)
CALIBRATION = "download_receipt_controls::download_receipt_witness_win32_calibration"
BASELINE = "download_receipt_controls::download_receipt_witness_ordinary_baseline"
HELD = "download_receipt_controls::download_receipt_windows_real_handle_refusal_before_body"
CAL_MARK = "SECTION32_CDB_CALIBRATION_BOUNDARY"
BEFORE_ROLLBACK = "SECTION32_CDB_BEFORE_ROLLBACK"
AFTER_ROLLBACK = "SECTION32_CDB_AFTER_ROLLBACK"
ARM64 = 0xAA64
MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
MAX_LOG_BYTES = 256 * 1024


class Unavailable(RuntimeError):
    """A stable reason code; private paths and debugger data stay local."""


def need(condition, reason):
    if not condition:
        raise Unavailable(reason)


def hashed(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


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


def find_cdb():
    for base in filter(None, (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"))):
        path = Path(base) / "Windows Kits" / "10" / "Debuggers" / "arm64" / "cdb.exe"
        if path.is_file() and not path.is_symlink() and pe_metadata(path, False) == ARM64:
            return path
    raise Unavailable("arm64_cdb_not_found_in_installed_windows_sdk")


def observer_commands(point, module="transport_contract"):
    intro = f".symopt+ 0x400; .symopt- 0x40; .reload /f; lmv m {module}*; "
    if point == "calibration":
        return (intro + f'bm *!*section32_witness_calibration_values* ".echo {CAL_MARK}; '
                'dv /t sample_id; dv /t os_code; dv /t rollback_complete; gc"; bl; g')
    if point == "held":
        # Capturing a source stop and its raw locals is a survey, not a typed
        # same-operation event. A calibrated decoder is deliberately required
        # before this path can signal a holder.
        return (intro + f'bp `transfer_staging.rs:244` ".echo {BEFORE_ROLLBACK}; '
                '? @$tpid; ? @$tid; dv /t error; dv /t id; gc"; '
                f'bp `transfer_staging.rs:245` ".echo {AFTER_ROLLBACK}; '
                '? @$tpid; ? @$tid; dv /t error; dv /t rollback_complete; dv /t id; gc"; bl; g')
    raise ValueError("unknown witness probe")


def debugger_args(cdb, exe, pdb, source, point):
    actual_test = CALIBRATION if point == "calibration" else HELD
    args = [str(cdb), "-G", "-lines", "-y", str(pdb.parent), "-srcpath", str(source),
            "-c", observer_commands(point), str(exe), "--exact", actual_test,
            "--nocapture", "--test-threads=1"]
    if point == "calibration":
        args.append("--ignored")
    return args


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
                feed.seek(scan_at)
                batch = feed.read(MAX_LOG_BYTES - scan_at + 1)
                if batch:
                    scan_at += len(batch)
                    for line in (pending + batch).splitlines(keepends=True):
                        if line.endswith(b"\n"):
                            pending = b""
                            marker = line.decode(errors="replace").strip()
                            if marker in (CAL_MARK, BEFORE_ROLLBACK, AFTER_ROLLBACK):
                                flags.append({"marker": marker, "observed_monotonic_ns": time.monotonic_ns()})
                        else:
                            pending = line
                if child.poll() is not None:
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


def check_test(log):
    return bool(re.search(rb"(?m)^test result: ok\. 1 passed; 0 failed;", log.read_bytes()))


def compile_own(crate, private, toolchain):
    spec = importlib.util.spec_from_file_location("preparation", HERE / "prepare-production-run.py")
    prep = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prep)
    source = prep.unpack(crate, private / "unpacked")
    build = private / "build"
    with (private / "build.log").open("wb") as log:
        subprocess.run(["cargo", f"+{toolchain}", "test", "--release", "--locked", "--offline",
                        "--features", "engine-tests,download", "--test", "transport_contract", "--no-run",
                        "--message-format=json", "--target-dir", str(build)], cwd=source, stdout=log,
                       stderr=subprocess.STDOUT, check=True, timeout=35 * 60)
    executables = set()
    for line in (private / "build.log").read_text(errors="replace").splitlines():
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
    return executable, source


def survey_held(executable, pdb, cdb, source, env, private):
    target = private / "owned-target"
    target.mkdir()
    (target / "ordinary.bin").write_bytes(b"ordinary synthetic file")
    nonce = os.urandom(12).hex()
    locker = subprocess.Popen([sys.executable, "-B", live.__file__, "holder", str(target), nonce,
                               "--win32-fixture"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL)
    reader = live.Stream(locker.stdout)
    report = {"recovery_signals": 0, "cleanup_release_confirmed": False}
    try:
        status, hello = reader.next(4)
        need(status == "event" and isinstance(hello, dict)
             and hello.get("owner_pid") == locker.pid and hello.get("handle") == nonce
             and hello.get("status") == "holding" and hello.get("source") == "win32_directory"
             and type(hello.get("owner_birth_filetime")) is int and hello["owner_birth_filetime"] > 0,
             "owned_win32_holder_did_not_open")
        report["holder_pid"] = locker.pid
        report["holder_birth_filetime"] = hello["owner_birth_filetime"]
        report["holder_handle_label"] = nonce
        held_log = private / "held-debugger.log"
        report.update(run_logged(debugger_args(cdb, executable, pdb, source / "src/managed", "held"),
                                 held_log, {**env, "SECTION32_WITNESS_LOCK_ROOT": str(target),
                                            "SECTION32_WITNESS_HANDLE_LABEL": nonce}, 35))
        report["held_test_reported_success"] = check_test(held_log)
        live.pipewrite(locker.stdin, {"command": "probe", "handle": nonce})
        report["still_held_after_debugger"] = reader.next(2) == ("event", {"handle": nonce, "still_held": True})
        report["destination_absent"] = not (target / "out").exists()
        report["sentinel_preserved"] = (target / "ordinary.bin").read_bytes() == b"ordinary synthetic file"
        report["owned_entries_before_cleanup"] = len(list(target.iterdir()))
    except Unavailable as issue:
        report["stop_reason"] = str(issue)
    finally:
        if locker.poll() is None:
            try:
                live.pipewrite(locker.stdin, {"command": "cleanup", "handle": nonce})
                report["cleanup_release_confirmed"] = reader.next(2) == ("event",
                                                                       {"handle": nonce, "cleanup_released": True})
                locker.stdin.close()
            except (BrokenPipeError, OSError):
                pass
        report["holder_exit"] = live.wait_owned(locker)
        reader.close()
        report["target_root_removed"] = False
        if (report.get("held_test_reported_success") and report["cleanup_release_confirmed"]
                and report["holder_exit"] == 0 and report.get("sentinel_preserved")
                and report.get("owned_entries_before_cleanup") == 1):
            try:
                (target / "ordinary.bin").unlink()
                target.rmdir()
                report["target_root_removed"] = True
            except OSError:
                report["cleanup_issue"] = "owned_target_removal_failed"
    # Keep the private raw directory until the runner owns cleanup. Only the
    # allowlisted terminal/exit rows and this structural summary are sealed.
    return report


def hosted(crate, private, evidence, toolchain):
    summary = {"platform": platform.system(), "architecture": platform.machine(),
               "os_release": platform.release(), "os_version": platform.version(),
               "calibration": "not_run", "ordinary": "not_run", "held": "not_run",
               "recovery": "not_run", "native_decoder_calibrated": False}
    private.mkdir(mode=0o700)
    evidence.mkdir(mode=0o700, exist_ok=True)
    try:
        need(summary["platform"] == "Windows" and summary["architecture"].lower() in ("arm64", "aarch64"),
             "windows_arm64_runner_required")
        executable, source = compile_own(crate, private, toolchain)
        summary["original_cargo_profile"] = "release_no_debug_override"
        summary["consumer_image_preflight"] = {"exe_sha256": hashed(executable),
                                                "machine": pe_metadata(executable, False)}
        pdb, identity = matching_symbols(executable)
        summary["image"] = identity
        cdb = find_cdb()
        summary["cdb_sha256"] = hashed(cdb)
        summary["cdb_machine"] = "arm64"
        env = {key: value for key, value in os.environ.items()
               if key.upper() not in {"_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "SECTION32_WITNESS_LOCK_ROOT"}}
        env["SECTION32_DOWNLOAD_RECEIPTS"] = str(evidence)
        log = private / "calibration-debugger.log"
        summary["calibration_observer"] = run_logged(
            debugger_args(cdb, executable, pdb, source / "tests/common", "calibration"), log, env, 25)
        need(check_test(log), "calibration_test_effects_not_confirmed")
        printed = log.read_text(errors="replace")
        version = re.search(r"Windows Debugger Version ([0-9.]+)", printed)
        summary["cdb_version"] = version[1] if version else None
        summary["calibration_values"] = calibration_values(printed)
        summary["calibration"] = "own_controls_readable"
        baseline = private / "ordinary.log"
        summary["ordinary_observer"] = run_logged(
            [str(executable), "--exact", BASELINE, "--ignored", "--nocapture", "--test-threads=1"],
            baseline, env, 20)
        summary["ordinary"] = "owned_baseline_observed" if check_test(baseline) else "baseline_failed"
        need(summary["ordinary"] == "owned_baseline_observed", "ordinary_baseline_failed")
        summary["held_survey"] = survey_held(executable, pdb, cdb, source, env, private)
        summary["held"] = ("terminal_fixture_observed" if summary["held_survey"].get("held_test_reported_success")
                           else "held_survey_incomplete")
        # An external debugger line hit and calibration in a different
        # operation cannot authorize release within the SDK operation.
        raise Unavailable("typed_sdk_first_error_and_rollback_decoder_unavailable")
    except (Unavailable, subprocess.SubprocessError, OSError, ValueError) as error:
        code = str(error) if isinstance(error, Unavailable) else type(error).__name__
        summary["stop_reason"] = code
        print(f"Section 32 Windows witness stopped: {code}.", file=sys.stderr)
        return 2
    finally:
        (evidence / "windows-witness-hosted.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("private", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("toolchain")
    args = parser.parse_args()
    return hosted(args.crate.resolve(strict=True), args.private.resolve(), args.evidence.resolve(), args.toolchain)


if __name__ == "__main__":
    raise SystemExit(main())
