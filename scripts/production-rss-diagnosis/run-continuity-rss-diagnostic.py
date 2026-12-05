"""Run one frozen, isolated calibration with separately bounded RSS diagnosis."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


CANDIDATE = "da40c176fa66c763beb04e72f899e820bdc80702"
CANDIDATE_TREE = "214022b839a0238544037812dfc50c016259f065"
PACKAGE = "578ba3e8390753922df67af0c1e559f4cef6021fb5988012a375104d8ea2ddd4"
ALTERNATE_SAMPLER = "8cbad0d7773748f71bd531fcb118eec6c70228790ec735f1bee1fc572b7c9477"


def verify_alternate(original, alternate):
    result = subprocess.check_output(
        ["git", "-C", str(alternate), "rev-parse", "HEAD", "HEAD^{tree}"], text=True, timeout=15,
    ).splitlines()
    if result != [CANDIDATE, CANDIDATE_TREE]:
        raise ValueError("the alternate sampler must start from the same frozen source")
    changes = subprocess.check_output(
        ["git", "-C", str(alternate), "status", "--porcelain"], text=True, timeout=15,
    ).splitlines()
    if changes != [" M scripts/sample-production-resources.py",
                   " M scripts/tests/test_sample_production_resources.py"]:
        raise ValueError("the alternate test directory has other source changes")
    for relative in ("scripts/run-production-reliability.py", "scripts/prepare-test-engine.py"):
        if (original / relative).read_bytes() != (alternate / relative).read_bytes():
            raise ValueError(f"the alternate test changed {relative}")
    probe = alternate / "scripts/sample-production-resources.py"
    with probe.open("rb") as payload:
        if hashlib.file_digest(payload, "sha256").hexdigest() != ALTERNATE_SAMPLER:
            raise ValueError("the alternate sampler differs from the qualified directory observer")
    return alternate / "scripts/run-production-reliability.py"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--alternate-sampler-source", type=Path)
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    build_path = args.build.resolve(strict=True)
    build = json.loads(build_path.read_bytes())
    root = args.output.resolve()
    if (build["commit"], build["tree"], build["crate_sha256"]) != (CANDIDATE, CANDIDATE_TREE, PACKAGE):
        raise ValueError("the build receipt does not identify the frozen candidate")
    with Path(build["crate"]).open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != PACKAGE:
            raise ValueError("the exact candidate crate SHA-256 differs")
    identifiers = subprocess.check_output(
        ["git", "-C", str(source), "rev-parse", "HEAD", "HEAD^{tree}"], text=True, timeout=15).splitlines()
    if identifiers != [CANDIDATE, CANDIDATE_TREE]:
        raise ValueError("the source checkout does not identify the frozen candidate")
    if subprocess.check_output(["git", "-C", str(source), "status", "--porcelain"], timeout=15):
        raise ValueError("the frozen source checkout is dirty")
    supervisor = source / "scripts/run-production-reliability.py"
    if args.alternate_sampler_source:
        supervisor = verify_alternate(source, args.alternate_sampler_source.resolve(strict=True))
    root.mkdir(mode=0o700)
    native_root = root / "native-calibration"
    observer_output = root / "supplemental-phases.jsonl"
    method = Path(__file__).with_name("collect-continuity-rss-subphases.py").resolve(strict=True)
    start_native = [sys.executable, "-B", str(supervisor),
                    "--scope", "calibration", "--root", str(native_root),
                    "--build-receipt", str(build_path)]
    start_observer = [sys.executable, "-B", str(method), "--root", str(native_root),
                      "--commit", CANDIDATE, "--crate-sha256", PACKAGE, "--ready-timeout", "90",
                      "--output", str(observer_output)]
    timed_out = False
    native_forced = False
    observer_forced = False
    with (root / "native.log").open("xb") as native_log, (root / "observer.log").open("xb") as observer_log:
        native = subprocess.Popen(start_native, cwd=source, stdout=native_log, stderr=subprocess.STDOUT)
        observer = subprocess.Popen(start_observer, cwd=source, stdout=observer_log, stderr=subprocess.STDOUT)
        try:
            native.wait(timeout=52 * 60)
        except subprocess.TimeoutExpired:
            timed_out = True
            native.terminate()
            try:
                native.wait(timeout=140)
            except subprocess.TimeoutExpired:
                native_forced = True
                native.kill()
                native.wait(timeout=10)
        finally:
            try:
                observer.wait(timeout=20)
            except subprocess.TimeoutExpired:
                observer.terminate()
                try:
                    observer.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    observer_forced = True
                    observer.kill()
                    observer.wait(timeout=10)
    measured = []
    trailing_partial = False
    if observer_output.is_file():
        raw = observer_output.read_bytes()
        trailing_partial = bool(raw and not raw.endswith(b"\n"))
        if trailing_partial:
            raw = raw.rpartition(b"\n")[0]
        measured = [json.loads(line) for line in raw.splitlines()]
    result = {"formal_eligible": False, "candidate_commit": CANDIDATE, "crate_sha256": PACKAGE,
              "alternate_sampler_sha256": ALTERNATE_SAMPLER if args.alternate_sampler_source else None,
              "supervisor_exit": native.returncode, "observer_exit": observer.returncode,
              "supervisor_timed_out": timed_out, "supervisor_forced": native_forced,
              "observer_forced": observer_forced,
              "observation_lines": len(measured), "trailing_partial_observation": trailing_partial,
              "observed_phases": sorted({(point.get("phase") or {}).get("event")
                                         for point in measured if point.get("phase")})}
    with (root / "supplemental-receipt.json").open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")
    print(json.dumps(result, sort_keys=True))
    accepted = (not timed_out and not observer_forced and not trailing_partial
                and native.returncode == observer.returncode == 0
                and measured and measured[0]["stage"] == "diagnostic-only"
                and measured[-1] == {"stage": "owned-stop"} and len(measured) > 60
                and "fault_effects" in result["observed_phases"])
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
