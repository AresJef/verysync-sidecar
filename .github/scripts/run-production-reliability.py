#!/usr/bin/env python3
"""Supervise the caller's isolated continuous reliability workload and sampler."""

import argparse
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import time

import psutil


SCRIPTS = Path(__file__).resolve().parent
MIN_FREE = 20 * 1024**3
MAX_GROWTH = 32 * 1024**3
BUCKETS = ("staging", "backups", "witnesses", "cache", "receipts", "coredata", "instruments")
MODES = {"smoke": (1, 2, 20, 25, 35, 2), "calibration": (3, 1200, 600, 600, 600, 300),
         "hosted": (8, 1200, 600, 600, 600, 300), "local": (48, 1200, 600, 600, 600, 300)}
MATCHED_IDENTITY_FIELDS = (
    "commit", "tree", "cargo_lock_sha256", "crate_sha256", "sdk_binary_sha256", "engine_sha256",
    "platform", "platform_release", "platform_version", "architecture",
    "warmup_s", "active_s", "faults_s", "idle_s", "cooldown_s",
)


def recorded_page_size(identity):
    if "page_size" not in identity:
        return None
    size = identity["page_size"]
    if type(size) is not int or size <= 0:
        raise ValueError("invalid hardware page_size")
    return size


def verify_calibration_identity(current, prior):
    if prior.get("scope") != "calibration":
        raise ValueError("the comparison must use a calibration receipt")
    image = current.get("runner_image_version")
    hosted_linux = (current.get("scope") == "hosted"
                    and current.get("platform") == prior.get("platform") == "Linux"
                    and isinstance(image, str) and image.strip() and image == prior.get("runner_image_version"))
    if recorded_page_size(current) != recorded_page_size(prior):
        raise ValueError("formal/calibration page_size differs")
    for key in MATCHED_IDENTITY_FIELDS:
        if hosted_linux and key in ("platform_release", "platform_version"):
            continue
        if not current.get(key) or current[key] != prior.get(key):
            raise ValueError(f"formal/calibration {key} differs")
    if current.get("runner_image_version") != prior.get("runner_image_version"):
        raise ValueError("formal/calibration hosted runner images differ")


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def atomic_receipt(path, value):
    temporary = path.with_suffix(".part")
    with temporary.open("x", encoding="utf-8") as file:
        json.dump(value, file, indent=2, sort_keys=True)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    temporary.replace(path)


def journal(path):
    if not path.is_file():
        return []
    body = path.read_bytes()
    if not body.endswith(b"\n"):
        body = body.rsplit(b"\n", maxsplit=1)[0] if b"\n" in body else b""
    return [json.loads(line) for line in body.splitlines()]


def isolate_child(command, log, environment):
    ownership = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
                 else {"start_new_session": True})
    return subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=environment,
                            **ownership)


def wait_ready(process, events, request_stop):
    until = time.monotonic() + 60
    while time.monotonic() < until:
        for record in journal(events):
            if record["event"] == "ready":
                return record
        if process.poll() is not None:
            raise RuntimeError(f"owned SDK exited before readiness ({process.returncode})")
        if request_stop:
            raise RuntimeError("continuous test stopped before readiness")
        time.sleep(.1)
    raise TimeoutError("owned SDK readiness deadline expired")


def run(options):
    if psutil.__version__ != "7.2.2":
        raise RuntimeError("psutil 7.2.2 is required")
    build_receipt = None
    if options.build_receipt:
        build_receipt = json.loads(options.build_receipt.read_bytes())
        if options.test_bin is not None or options.crate is not None or options.crate_sha256 is not None:
            raise ValueError("use the frozen build receipt without manual build arguments")
        options.test_bin = Path(build_receipt["sdk_binary"])
        options.crate = Path(build_receipt["crate"])
        options.crate_sha256 = build_receipt["crate_sha256"]
    if options.test_bin is None:
        raise ValueError("select one actual workload binary")
    build = options.test_bin.resolve(strict=True)
    binary_hash = sha256(build)
    if build_receipt and binary_hash != build_receipt["sdk_binary_sha256"]:
        raise RuntimeError("the workload binary differs from the frozen build receipt")
    engine = Path(os.environ["VERYSYNC_TEST_BINARY"]).resolve(strict=True)
    expected_engine = os.environ["VERYSYNC_TEST_BINARY_SHA256"]
    if expected_engine != sha256(engine):
        raise RuntimeError("the explicitly selected engine does not match its pin")
    scope = options.scope
    rounds, warm, active, faults, idle, cool = MODES[scope]
    full_span = warm + rounds * (active + faults + idle) + cool
    if scope != "smoke" and build_receipt is None:
        raise ValueError("the calibration or formal run needs the exact crate and SHA-256")
    crate = options.crate.resolve(strict=True) if options.crate is not None else None
    crate_digest = sha256(crate) if crate is not None else None
    if crate_digest != options.crate_sha256:
        raise RuntimeError("the selected crate does not match the expected candidate")
    root = options.root.parent.resolve(strict=True) / options.root.name
    if shutil.disk_usage(root.parent).free < MIN_FREE:
        raise RuntimeError("the volume has less than 20 GiB available")
    config = {
        "scope": scope, "sdk_binary_sha256": binary_hash, "engine_sha256": expected_engine,
        "page_size": mmap.PAGESIZE, "platform": platform.system(), "platform_release": platform.release(),
        "platform_version": platform.version(), "runner_image_version": os.environ.get("ImageVersion"),
        "architecture": platform.machine(),
        "commit": build_receipt.get("commit") if build_receipt else None,
        "tree": build_receipt.get("tree") if build_receipt else None,
        "cargo_lock_sha256": build_receipt.get("cargo_lock_sha256") if build_receipt else None,
        "crate_sha256": crate_digest, "rounds": rounds, "warmup_s": warm, "active_s": active,
        "faults_s": faults, "idle_s": idle, "cooldown_s": cool,
        "capacity_floor_bytes": MIN_FREE, "max_volume_growth_bytes": MAX_GROWTH,
        "started_unix_ns": time.time_ns(),
    }
    if options.calibration_identity is not None:
        verify_calibration_identity(config, json.loads(options.calibration_identity.read_bytes()))
    root.mkdir(mode=0o700)
    atomic_receipt(root / "identity.json", config)
    environment = os.environ | {"VERYSYNC_CONTINUOUS_ROOT": str(root), "VERYSYNC_CONTINUOUS_SCOPE": scope}
    events = root / "instruments" / "events.jsonl"
    samples = root / "instruments" / "samples.jsonl"
    requested = []
    sampler = None
    fixture = None
    failure = None
    forced = False

    def stop(reason, _frame=None):
        if not requested:
            requested.append(str(reason))
            (root / "stop").touch()

    def signal_handler(signum, frame):
        stop(signal.Signals(signum).name, frame)

    for number in (signal.SIGINT, signal.SIGTERM):
        signal.signal(number, signal_handler)

    with (root / "sdk.log").open("xb") as sdk_log, (root / "sampler.log").open("xb") as sampler_log:
        try:
            fixture = isolate_child([
                str(build), "--exact", "production_reliability::production_reliability_continuous",
                "--ignored", "--nocapture", "--test-threads=1",
            ], sdk_log, environment)
            ready = wait_ready(fixture, events, requested)
            if ready["sdk_pid"] != fixture.pid or ready["scope"] != scope:
                raise RuntimeError("owned test process or scope differs from its readiness receipt")
            if ready["engine_sha256"] != expected_engine or bytes(ready["sdk_image_sha256"]).hex() != config["sdk_binary_sha256"]:
                raise RuntimeError("the engine or SDK digest differs from readiness")
            sdk = psutil.Process(fixture.pid)
            engine_process = psutil.Process(ready["engine_pid"])
            if sdk not in engine_process.parents() or not Path(engine_process.exe()).samefile(engine):
                raise RuntimeError("the native engine image is outside the SDK-owned process tree")
            if not Path(sdk.exe()).samefile(build):
                raise RuntimeError("the running SDK image differs from the tested binary")
            process_roles = {"sdk": {"pid": sdk.pid, "creation_time": sdk.create_time()},
                             "engine": {"pid": engine_process.pid, "creation_time": engine_process.create_time()}}
            atomic_receipt(root / "processes.json", process_roles)
            sampler_command = [sys.executable, str(SCRIPTS / "sample-production-resources.py"),
                               "--root", str(root), "--output", str(samples),
                               "--stop", str(root / "sampler-stop")]
            if scope == "smoke":
                sampler_command += ["--interval", "1", "--max-gap", "5"]
            for bucket in ("coredata", "backups"):
                sampler_command += ["--track-parts", bucket]
            for name in BUCKETS:
                sampler_command += ["--bucket", name]
            for role, info in process_roles.items():
                sampler_command += ["--process", f"{role}={info['pid']}={info['creation_time']}"]
            sampler = isolate_child(sampler_command, sampler_log, environment)
            limit = time.monotonic() + 15
            while not samples.is_file() or samples.stat().st_size == 0:
                if sampler.poll() is not None or time.monotonic() >= limit or requested:
                    raise RuntimeError("independent sampler did not establish its first heartbeat")
                time.sleep(.1)
            (root / "go").touch()
            stop_at = None
            wall_deadline = time.monotonic() + full_span + 90
            while fixture.poll() is None:
                if sampler.poll() is not None and not requested:
                    stop(f"sampler-exited-{sampler.returncode}")
                    failure = "independent sampler ended while the workload was active"
                if time.monotonic() >= wall_deadline and not requested:
                    stop("workload-deadline")
                    failure = "continuous workload exceeded its fixed duration and shutdown grace"
                if requested:
                    stop_at = stop_at or time.monotonic()
                    if time.monotonic() - stop_at >= 75:
                        raise TimeoutError("workload did not shut down after the scoped stop request")
                time.sleep(.5)
        except (OSError, ValueError, RuntimeError, TimeoutError, psutil.Error) as error:
            failure = str(error)
            stop("supervisor-error")
        finally:
            if fixture is not None and fixture.poll() is None:
                try:
                    fixture.wait(timeout=35)
                except subprocess.TimeoutExpired:
                    fixture.kill()
                    fixture.wait(timeout=10)
                    forced = True
            (root / "sampler-stop").touch()
            if sampler is not None and sampler.poll() is None:
                try:
                    sampler.wait(timeout=35)
                except subprocess.TimeoutExpired:
                    sampler.kill()
                    sampler.wait(timeout=10)
                    forced = True

    with (root / "cleanup.log").open("xb") as clean:
        cleanup = subprocess.run(
            [sys.executable, str(SCRIPTS / "verify-owned-processes.py"), "check-cleanup"],
            stdout=clean, stderr=subprocess.STDOUT, env=environment, check=False, timeout=30,
        ).returncode
    sdk_records = journal(events)
    finished = [row for row in sdk_records if row["event"] == "round_complete"]
    exit_rows = [row for row in sdk_records if row["event"] == "exit"]
    inspected = {
        "scope": scope, "stop_requests": requested, "failure": failure, "forced": forced,
        "sdk_exit": fixture.returncode if fixture is not None else None, "cleanup_exit": cleanup,
        "sampler_exit": sampler.returncode if sampler is not None else None,
        "rounds": len(finished), "sampler_records": len(journal(samples)), "driver_exit_records": exit_rows,
    }
    atomic_receipt(root / "execution.json", inspected)
    print(json.dumps(inspected, sort_keys=True))
    if requested == ["SIGINT"] and not failure and not forced and cleanup == 0:
        return 130
    return 0 if (not requested and not failure and not forced and cleanup == 0
                 and inspected["sampler_exit"] == 0 and inspected["sdk_exit"] == 0
                 and len(finished) == rounds and exit_rows and exit_rows[0]["clean"]
                 and exit_rows[0]["complete"]) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=MODES, required=True)
    parser.add_argument("--root", type=Path, required=True, help="new run directory")
    parser.add_argument("--build-receipt", type=Path, help="build receipt from the clean candidate package")
    parser.add_argument("--calibration-identity", type=Path, help="matched calibration identity to verify before native startup")
    parser.add_argument("--test-bin", type=Path, help="prebuilt file_transfer_engine test executable")
    parser.add_argument("--crate", type=Path, help="exact frozen Cargo archive")
    parser.add_argument("--crate-sha256")
    options = parser.parse_args()
    return run(options)


if __name__ == "__main__":
    raise SystemExit(main())
